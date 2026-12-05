/**
 * OpenHunt Detection: SPA State Manipulation
 * ID: hunt-spa-state-manipulation
 * Category: XSS & Client-Side
 * Colour: #f59e0b
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/spa-state-manipulation/
 * Community overlap: none
 */
/**
 * Case-insensitive header lookup helper.
 * Caido SDK getHeaders() returns original-case keys (e.g. Content-Type, X-Powered-By).
 * This helper normalises them to lowercase for consistent access.
 */
function lowerHeaders(hdrs) {
  const out = {};
  const keys = Object.keys(hdrs);
  for (let i = 0; i < keys.length; i++) {
    out[keys[i].toLowerCase()] = hdrs[keys[i]];
  }
  return out;
}

export async function run({ request, response }, sdk) {
  if (!response) return;

  if ((response.getBody()?.length ?? 0) > 500000) return;

  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  // Only scan HTML and JavaScript responses
  if (
    !contentType.includes('text/html') &&
    !contentType.includes('javascript') &&
    !contentType.includes('ecmascript') &&
    !contentType.includes('application/json')
  ) return;

  const host = request.getHost();
  const path = request.getPath();
  const respBody = response.getBody()?.toText() ?? '';

  if (!respBody) return;

  const indicators = [];

  // --- Detection 1: Client-side auth state in responses ---
  const authStatePatterns = [
    { re: /["']isAdmin["']\s*:/g, label: 'isAdmin — client-side admin flag' },
    { re: /["']isAuthenticated["']\s*:/g, label: 'isAuthenticated — client-side auth flag' },
    { re: /["']userRole["']\s*:/g, label: 'userRole — client-side role assignment' },
    { re: /["']permissions["']\s*:\s*\[/g, label: 'permissions — client-side permission array' },
    { re: /["']featureFlags["']\s*:/g, label: 'featureFlags — client-side feature gating' },
    { re: /["']canAccess["']\s*:/g, label: 'canAccess — client-side access control' },
    { re: /["']hasPermission["']\s*:/g, label: 'hasPermission — client-side permission check' },
  ];

  for (const { re, label } of authStatePatterns) {
    if (re.test(respBody)) {
      indicators.push(label);
    }
  }

  // --- Detection 2: Route guard patterns ---
  const routeGuardPatterns = [
    { re: /\brequiresAuth\b/, label: 'requiresAuth — route-level auth guard' },
    { re: /\bcanActivate\b/, label: 'canActivate — Angular route guard' },
    { re: /\bPrivateRoute\b/, label: 'PrivateRoute — React private route component' },
    { re: /\bAuthGuard\b/, label: 'AuthGuard — generic auth guard class' },
    { re: /\bbeforeRouteEnter\b/, label: 'beforeRouteEnter — Vue navigation guard' },
    { re: /\bauthRequired\b/, label: 'authRequired — route auth requirement' },
  ];

  for (const { re, label } of routeGuardPatterns) {
    if (re.test(respBody)) {
      indicators.push(label);
    }
  }

  // --- Detection 3: SPA state management stores ---
  const stateStorePatterns = [
    { re: /\bcreateStore\b.*\bredux\b|\bredux\b.*\bcreateStore\b/i, label: 'Redux store detected' },
    { re: /\bVuex\.Store\b|\bcreateStore\s*\(\s*\{/i, label: 'Vuex/Pinia store detected' },
    { re: /\bcreatePinia\b|\bdefineStore\b/, label: 'Pinia store detected' },
    { re: /__NEXT_DATA__/, label: '__NEXT_DATA__ — Next.js hydration state exposed' },
    { re: /__NUXT__/, label: '__NUXT__ — Nuxt.js hydration state exposed' },
    { re: /window\.__STATE__/, label: 'window.__STATE__ — global state object' },
    { re: /window\.__INITIAL_STATE__/, label: 'window.__INITIAL_STATE__ — SSR initial state' },
  ];

  for (const { re, label } of stateStorePatterns) {
    if (re.test(respBody)) {
      indicators.push(label);
    }
  }

  // --- Detection 4: SPA framework fingerprints in response body ---
  const frameworkPatterns = [
    { re: /data-reactroot|_reactRootContainer|react\.production\.min\.js|react-dom[.\/"]/i, label: 'React — framework fingerprint detected' },
    { re: /data-v-[a-f0-9]{6,}|data-server-rendered="true"|vue\.runtime\.[a-z]+\.js/i, label: 'Vue — framework fingerprint detected' },
    { re: /ng-version=|ng-app=|ng-controller=|angular\.min\.js/i, label: 'Angular — framework fingerprint detected' },
    { re: /id="___gatsby"|__PATH_PREFIX__|gatsby-chunk-mapping/, label: 'Gatsby — framework fingerprint detected' },
    { re: /class="ember-application"|ember-view|ember\.min\.js/, label: 'Ember — framework fingerprint detected' },
    { re: /svelte-[a-z0-9]{6,}|__svelte/, label: 'Svelte/SvelteKit — framework fingerprint detected' },
    { re: /__remixContext|__remixManifest/, label: 'Remix — framework fingerprint detected' },
  ];

  for (const { re, label } of frameworkPatterns) {
    if (re.test(respBody)) {
      indicators.push(label);
    }
  }

  // --- Detection 5: JWT in response body ---
  // Match eyJ followed by base64url characters (at least 20 chars for a valid JWT header)
  const jwtRe = /eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/;
  if (jwtRe.test(respBody)) {
    // Only flag for HTML/JS where it's accessible to client-side scripts
    if (contentType.includes('text/html') || contentType.includes('javascript')) {
      indicators.push('JWT token found in HTML/JS response body — accessible to client-side scripts');
    }
  }

  if (indicators.length === 0) return;

  const dedupeKey = `detect:hunt-spa-state-manipulation:${host}:${path}`;

  await sdk.findings.create({
    title: 'DETECT: SPA State Manipulation Surface',
    description: `Host: ${host}\nPath: ${path}\nIndicators found: ${indicators.length}\n\n${indicators.map(i => '- ' + i).join('\n')}\n\nClient-side state and authorization logic can be tampered via browser devtools, local storage manipulation, or intercepting proxy. Any access control enforced only on the client is bypassable.\nNext step: Inspect the state objects in browser devtools, modify auth flags (isAdmin, userRole), and verify whether the server enforces the same restrictions.\nSkill: ~/.claude/skills/spa-state-manipulation/`,
    reporter: 'openhunt-detect',
    request,
    dedupeKey: dedupeKey,
  });
}
