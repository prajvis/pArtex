/** Info commands: viewer, plugins, health, setup, auth-status */

import { Client } from "@caido/sdk-client";
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "fs";
import { dirname } from "path";
import { getClient, loadConfig, SecretsTokenCache, MemoryTokenCache, SECRETS_PATH, isCachedTokenValid, type CaidoSecrets } from "../client";
import { PLUGIN_PACKAGES_QUERY } from "../graphql";

export async function cmdViewer() {
  const client = await getClient();
  const viewer = await client.user.viewer();
  console.log(JSON.stringify(viewer, null, 2));
}

export async function cmdPlugins() {
  const client = await getClient();
  const result = await client.graphql.query(PLUGIN_PACKAGES_QUERY, {});
  console.log(JSON.stringify((result as any).pluginPackages, null, 2));
}

export async function cmdHealth() {
  const client = await getClient();
  const health = await client.health();
  console.log(JSON.stringify(health, null, 2));
}

export async function cmdSetup(pat: string, url: string) {
  console.log(`Connecting to ${url}...`);

  const setupCache = new SecretsTokenCache();
  await setupCache.clear();

  const client = new Client({
    url,
    auth: { pat, cache: setupCache },
  });

  try {
    await client.connect({ ready: { retries: 3, timeout: 5000, interval: 1000 } });
  } catch (err: any) {
    console.error(`Failed to connect: ${err.message}`);
    console.error("\nMake sure:");
    console.error(`  1. Caido is running at ${url}`);
    console.error("  2. The PAT was created in Caido → Settings → Developer → Personal Access Tokens");
    process.exit(1);
  }

  const viewer = await client.user.viewer();
  console.log(`Authenticated as: ${(viewer as any).username || (viewer as any).id || JSON.stringify(viewer)}`);

  // Save PAT and URL (access token already cached by SecretsTokenCache during connect)
  const dir = dirname(SECRETS_PATH);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });

  let secrets: Record<string, any> = {};
  if (existsSync(SECRETS_PATH)) {
    try { secrets = JSON.parse(readFileSync(SECRETS_PATH, "utf-8")); } catch {}
  }
  if (!secrets.caido) secrets.caido = {};
  secrets.caido.url = url;
  secrets.caido.pat = pat;
  writeFileSync(SECRETS_PATH, JSON.stringify(secrets, null, 2));

  console.log(`\nSaved to ${SECRETS_PATH}`);
  console.log(`URL: ${url}`);
  console.log(`PAT: ${pat.slice(0, 12)}...`);
  console.log(`Access token: cached`);
}

/**
 * Validate a PAT WITHOUT saving anything (used by the setup web app's Caido
 * "Test" button). Reads the PAT+URL from env (CAIDO_PAT/CAIDO_URL via
 * loadConfig) and an in-memory cache, so it tests exactly that PAT and leaves
 * secrets.json untouched. Emits a single JSON line to stdout for the caller.
 */
export async function cmdValidate() {
  const config = loadConfig();
  if (!config.pat) {
    console.log(JSON.stringify({ ok: false, error: "no PAT provided (set CAIDO_PAT)" }));
    return;
  }

  const client = new Client({
    url: config.url,
    auth: { pat: config.pat, cache: new MemoryTokenCache() },
  });

  try {
    await client.connect({ ready: { retries: 2, timeout: 4000, interval: 1000 } });
  } catch (err: any) {
    console.log(JSON.stringify({
      ok: false,
      url: config.url,
      error: `could not reach Caido at ${config.url} — is Caido running?`,
    }));
    return;
  }

  try {
    const viewer = await client.user.viewer();
    const user = (viewer as any).username || (viewer as any).id || null;
    console.log(JSON.stringify({ ok: true, url: config.url, user }));
  } catch (err: any) {
    console.log(JSON.stringify({
      ok: false,
      url: config.url,
      error: "connected to Caido, but the PAT was rejected",
    }));
  }
}

export async function cmdAuthStatus() {
  const config = loadConfig();

  const rawSecrets = existsSync(SECRETS_PATH)
    ? (() => { try { return JSON.parse(readFileSync(SECRETS_PATH, "utf-8")); } catch { return {}; } })()
    : {};
  const caidoSecrets: CaidoSecrets = (rawSecrets?.caido ?? {}) as CaidoSecrets;

  const cachedExpiresAt: string | null = caidoSecrets.cachedToken?.expiresAt ?? null;
  const cachedTokenValid = isCachedTokenValid(caidoSecrets);
  const hasPat = !!caidoSecrets.pat || !!process.env.CAIDO_PAT;

  const statusCache = new SecretsTokenCache();
  const client = new Client({
    url: config.url,
    auth: { pat: config.pat, cache: statusCache },
  });

  try {
    await client.connect({ ready: { retries: 2, timeout: 3000, interval: 1000 } });
    const viewer = await client.user.viewer();
    const health = await client.health();
    console.log(JSON.stringify({
      authenticated: true,
      authMode: config.authMode,
      hasPat,
      cachedTokenExpiresAt: cachedExpiresAt,
      cachedTokenValid,
      url: config.url,
      user: viewer,
      health,
    }, null, 2));
  } catch (err: any) {
    console.log(JSON.stringify({
      authenticated: false,
      authMode: config.authMode,
      hasPat,
      cachedTokenExpiresAt: cachedExpiresAt,
      cachedTokenValid,
      url: config.url,
      error: err.message,
    }, null, 2));
  }
}
