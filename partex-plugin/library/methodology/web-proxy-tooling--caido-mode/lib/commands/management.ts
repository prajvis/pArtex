/** Management commands: scopes, filters, environments, projects, hosted files, tasks */

import { getClient } from "../client";
import { CREATE_FILTER_PRESET, UPDATE_FILTER_PRESET } from "../graphql";

// Caido 0.57 requires a non-null Alias on filter presets; derive a safe slug
// from the name when the caller omits --alias.
function aliasSlug(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "filter";
}

// Flatten the 0.57 filter-preset GraphQL shape (clause is a Query union) to the
// flat object the SDK used to return.
function flattenFilter(f: any) {
  return { id: f.id, name: f.name, alias: f.alias, global: f.global, clause: f.clause?.code };
}

// ── Scopes ──

export async function cmdScopes() {
  const client = await getClient();
  const scopes = await client.scope.list();
  console.log(JSON.stringify(scopes, null, 2));
}

export async function cmdCreateScope(name: string, allow: string[], deny: string[]) {
  const client = await getClient();
  const scope = await client.scope.create({
    name,
    allowlist: allow,
    denylist: deny,
  });
  console.log(JSON.stringify(scope, null, 2));
}

export async function cmdUpdateScope(
  scopeId: string,
  name?: string,
  allow?: string[],
  deny?: string[],
) {
  const client = await getClient();
  const existing = await client.scope.get(scopeId);

  if (!existing) {
    console.error(`Scope ${scopeId} not found`);
    process.exit(1);
  }

  const scope = await client.scope.update(scopeId, {
    name: name ?? existing.name,
    allowlist: allow ?? existing.allowlist,
    denylist: deny ?? existing.denylist,
  });
  console.log(JSON.stringify(scope, null, 2));
}

export async function cmdDeleteScope(scopeId: string) {
  const client = await getClient();
  await client.scope.delete(scopeId);
  console.log(JSON.stringify({ deleted: scopeId }, null, 2));
}

/**
 * Idempotent scope upsert by NAME (not id): create the scope if no scope with
 * that name exists, otherwise update the existing one's allowlist. Built for the
 * setup launcher (caido-launch.sh) so a program's in-scope globs can be pushed
 * into Caido non-interactively. Denylist is left untouched on update.
 */
export async function cmdScopesSet(name: string, allow: string[]) {
  const client = await getClient();
  const scopes = await client.scope.list();
  const existing = scopes.find((s) => s.name === name);

  if (existing) {
    const scope = await client.scope.update(existing.id, {
      name: existing.name,
      allowlist: allow,
      denylist: existing.denylist,
    });
    console.log(JSON.stringify({ action: "updated", scope }, null, 2));
  } else {
    const scope = await client.scope.create({
      name,
      allowlist: allow,
      denylist: [],
    });
    console.log(JSON.stringify({ action: "created", scope }, null, 2));
  }
}

// ── Filters ──

export async function cmdFilters() {
  const client = await getClient();
  const filters = await client.filter.list();
  console.log(JSON.stringify(filters, null, 2));
}

export async function cmdCreateFilter(name: string, query: string, alias?: string) {
  const client = await getClient();
  const r: any = await client.graphql.mutation(CREATE_FILTER_PRESET, {
    input: { name, alias: alias || aliasSlug(name), clause: { HTTPQL: { code: query } }, global: false },
  });
  const payload = r.createFilterPreset;
  if (payload?.error) {
    console.error(`create-filter: ${payload.error.code || payload.error.__typename}`);
    process.exit(1);
  }
  console.log(JSON.stringify(flattenFilter(payload.filter), null, 2));
}

export async function cmdUpdateFilter(
  filterId: string,
  name?: string,
  query?: string,
  alias?: string,
) {
  const client = await getClient();
  const existing = await client.filter.get(filterId);

  if (!existing) {
    console.error(`Filter ${filterId} not found`);
    process.exit(1);
  }

  const r: any = await client.graphql.mutation(UPDATE_FILTER_PRESET, {
    id: filterId,
    input: {
      name: name ?? existing.name,
      alias: alias ?? existing.alias,
      clause: { HTTPQL: { code: query ?? existing.clause } },
      global: false,
    },
  });
  const payload = r.updateFilterPreset;
  if (payload?.error) {
    console.error(`update-filter: ${payload.error.code || payload.error.__typename}`);
    process.exit(1);
  }
  console.log(JSON.stringify(flattenFilter(payload.filter), null, 2));
}

export async function cmdDeleteFilter(filterId: string) {
  const client = await getClient();
  await client.filter.delete(filterId);
  console.log(JSON.stringify({ deleted: filterId }, null, 2));
}

// ── Environments ──

export async function cmdEnvs() {
  const client = await getClient();
  const envs = await client.environment.list();
  console.log(JSON.stringify(envs, null, 2));
}

export async function cmdCreateEnv(name: string) {
  const client = await getClient();
  // SDK's environment.create calls `options.variables.map(...)` and the
  // schema requires a non-null variables list, so pass an empty array.
  const env = await client.environment.create({ name, variables: [] });
  console.log(JSON.stringify({ id: env.id, name: env.name }, null, 2));
}

export async function cmdSelectEnv(envId?: string) {
  const client = await getClient();
  await client.environment.select(envId);
  console.log(JSON.stringify({ selected: envId || null }, null, 2));
}

export async function cmdEnvSet(envId: string, varName: string, value: string) {
  const client = await getClient();
  const env = await client.environment.get(envId);

  if (!env) {
    console.error(`Environment ${envId} not found`);
    process.exit(1);
  }

  // Check if variable exists
  const existing = env.variables.find(v => v.name === varName);
  if (existing) {
    await env.updateVariable(varName, { value });
  } else {
    await env.addVariable({ name: varName, value, kind: "PLAIN" });
  }

  console.log(JSON.stringify({ envId, variable: varName, value, action: existing ? "updated" : "created" }, null, 2));
}

export async function cmdDeleteEnv(envId: string) {
  const client = await getClient();
  await client.environment.delete(envId);
  console.log(JSON.stringify({ deleted: envId }, null, 2));
}

// ── Projects ──

export async function cmdProjects() {
  const client = await getClient();
  const projects = await client.project.list();
  console.log(JSON.stringify(projects, null, 2));
}

export async function cmdSelectProject(projectId: string) {
  const client = await getClient();
  await client.project.select(projectId);
  console.log(JSON.stringify({ selected: projectId }, null, 2));
}

// ── Hosted Files ──

export async function cmdHostedFiles() {
  const client = await getClient();
  const files = await client.hostedFile.list();
  console.log(JSON.stringify(files, null, 2));
}

export async function cmdDeleteHostedFile(fileId: string) {
  const client = await getClient();
  await client.hostedFile.delete(fileId);
  console.log(JSON.stringify({ deleted: fileId }, null, 2));
}

// ── Tasks ──

export async function cmdTasks() {
  const client = await getClient();
  const tasks = await client.task.list();
  console.log(JSON.stringify(tasks, null, 2));
}

export async function cmdCancelTask(taskId: string) {
  const client = await getClient();
  await client.task.cancel(taskId);
  console.log(JSON.stringify({ cancelled: taskId }, null, 2));
}
