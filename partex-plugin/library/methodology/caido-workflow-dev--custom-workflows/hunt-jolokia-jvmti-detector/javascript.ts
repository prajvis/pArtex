/**
 * OpenHunt Detection: Jolokia / JVMTI MBean Detector
 * ID: hunt-jolokia-jvmti-detector
 * Category: Cloud & Infrastructure
 * Colour: #dc2626
 * Dedup: per-host-path
 * Skill refs: ~/.claude/skills/insecure-management-interface/, ~/.claude/skills/java-rmi-exploitation/
 * Community overlap: none
 *
 * Detects exposed Jolokia endpoints, Spring Boot Actuator with Jolokia,
 * JVM DiagnosticCommand MBeans, and jvmtiAgentLoad primitives.
 * These are pre-authentication RCE indicators — P1 critical findings.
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

  const host = request.getHost();
  const path = request.getPath();
  const code = response.getCode();
  const respHeaders = lowerHeaders(response.getHeaders());
  const contentType = (respHeaders['content-type']?.[0] ?? '').toLowerCase();

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // Skip binary content types
  const binaryTypes = ['image/', 'font/', 'audio/', 'video/', 'application/octet-stream', 'application/zip', 'application/pdf'];
  if (binaryTypes.some(t => contentType.includes(t))) return;

  const respBody = response.getBody()?.toText() ?? '';
  const pathLower = path.toLowerCase();
  const bodyLower = respBody.toLowerCase();
  const findings = [];

  // --- Detection 1: Jolokia endpoint accessible (path-based) ---
  const jolokiaPathRegex = /\/(actuator\/)?jolokia(\/|$)/i;
  if (jolokiaPathRegex.test(path)) {
    if (code >= 200 && code < 300) {
      // Check for Jolokia JSON response signatures
      const isJolokiaResponse = respBody.includes('"request"') || respBody.includes('"value"')
        || respBody.includes('"agent"') || respBody.includes('"protocol"')
        || respBody.includes('"config"') || respBody.includes('MBeanServerConnection');

      if (isJolokiaResponse || contentType.includes('json')) {
        findings.push({
          title: 'DETECT: Jolokia/JVMTI MBean — Jolokia Endpoint Accessible (RCE)',
          detail: `Jolokia agent endpoint returned ${code}: ${path}\nJolokia provides unauthenticated JMX access over HTTP — this is a pre-auth RCE vector\nImmediate actions:\n  1. /jolokia/list — enumerate all registered MBeans\n  2. /jolokia/exec/com.sun.management:type=DiagnosticCommand/vmSystemProperties — read JVM props\n  3. /jolokia/exec/com.sun.management:type=DiagnosticCommand/compilerDirectivesAdd — file read\n  4. /jolokia/exec/java.lang:type=Runtime/exec — command execution\nAlso check /jolokia/read/java.lang:type=Runtime/ClassPath for classpath disclosure`,
          confidence: 'Critical',
        });
      }
    } else if (code === 401 || code === 403) {
      findings.push({
        title: 'DETECT: Jolokia/JVMTI MBean — Jolokia Endpoint Exists (Auth Required)',
        detail: `Jolokia endpoint exists but returned ${code}: ${path}\nThe Jolokia agent is deployed — attempt authentication bypass:\n  1. Try path traversal: /actuator/..;/jolokia/list\n  2. Try method override: X-HTTP-Method-Override: POST\n  3. Try alternate paths: /manage/jolokia, /api/jolokia, /internal/jolokia\n  4. Check for credential disclosure in /actuator/env or /actuator/configprops`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 2: com.sun.management MBean in response body ---
  if (bodyLower.includes('com.sun.management')) {
    const hasDiagnosticCommand = bodyLower.includes('diagnosticcommand');
    const hasHotSpotDiagnostic = bodyLower.includes('hotspotdiagnostic');

    if (hasDiagnosticCommand || hasHotSpotDiagnostic) {
      findings.push({
        title: 'DETECT: Jolokia/JVMTI MBean — DiagnosticCommand MBean Exposed',
        detail: `com.sun.management MBean reference detected in response body at ${path}\nDiagnosticCommand: ${hasDiagnosticCommand ? 'YES' : 'no'}\nHotSpotDiagnostic: ${hasHotSpotDiagnostic ? 'YES' : 'no'}\nDiagnosticCommand enables: vmSystemProperties (env var dump), compilerDirectivesAdd (arbitrary file read), vmInfo (JVM internals)\nHotSpotDiagnostic enables: dumpHeap (heap dump with credentials)`,
        confidence: 'Critical',
      });
    } else {
      findings.push({
        title: 'DETECT: Jolokia/JVMTI MBean — com.sun.management Reference',
        detail: `com.sun.management namespace detected in response at ${path}\nThis indicates JMX management beans are accessible — enumerate available MBeans via /jolokia/list or /jolokia/search/com.sun.management:*\nLook for DiagnosticCommand and HotSpotDiagnostic types for RCE primitives`,
        confidence: 'High',
      });
    }
  }

  // --- Detection 3: jvmtiAgentLoad in response ---
  if (bodyLower.includes('jvmtiagentload')) {
    findings.push({
      title: 'DETECT: Jolokia/JVMTI MBean — jvmtiAgentLoad Primitive',
      detail: `jvmtiAgentLoad reference detected in response at ${path}\nJVMTI agent loading allows injecting arbitrary native agents into a running JVM — this is a direct RCE primitive\nExploit: craft a malicious JVMTI agent (.so/.dll) and load it via the exposed endpoint\nThis is the highest-impact finding possible on a JVM target`,
      confidence: 'Critical',
    });
  }

  // --- Detection 4: DiagnosticCommand in response (without com.sun.management context) ---
  if (bodyLower.includes('diagnosticcommand') && !bodyLower.includes('com.sun.management')) {
    findings.push({
      title: 'DETECT: Jolokia/JVMTI MBean — DiagnosticCommand Reference',
      detail: `DiagnosticCommand detected in response at ${path} (outside com.sun.management context)\nDiagnosticCommand MBean provides: vmSystemProperties, vmInfo, compilerDirectivesAdd (file read), threadPrint\nVerify access via /jolokia/exec/com.sun.management:type=DiagnosticCommand/help`,
      confidence: 'High',
    });
  }

  // --- Detection 5: Jolokia version/agent info in response body ---
  if (!jolokiaPathRegex.test(path) && bodyLower.includes('jolokia')) {
    // Jolokia reference in a non-Jolokia path — might be a config leak or redirect
    const jolokiaUrlMatch = respBody.match(/["'](https?:\/\/[^"']*\/jolokia[^"']*?)["']/i);
    if (jolokiaUrlMatch) {
      findings.push({
        title: 'DETECT: Jolokia/JVMTI MBean — Jolokia URL Leaked in Response',
        detail: `Jolokia URL found in response body at ${path}\nLeaked URL: ${jolokiaUrlMatch[1]}\nThis may reveal an internal Jolokia endpoint — test the URL for direct access\nAlso check if the URL is accessible via SSRF`,
        confidence: 'Medium',
      });
    }
  }

  // --- Detection 6: Spring Boot Actuator with MBean/JMX indicators ---
  if (/^\/actuator(\/|$)/i.test(path) && code >= 200 && code < 300) {
    const hasMBeanRef = bodyLower.includes('mbean') || bodyLower.includes('mbeanserver');
    const hasJolokiaLink = bodyLower.includes('jolokia');
    if (hasMBeanRef || hasJolokiaLink) {
      findings.push({
        title: 'DETECT: Jolokia/JVMTI MBean — Actuator with JMX/Jolokia References',
        detail: `Spring Boot Actuator at ${path} references JMX/Jolokia in response\nMBean reference: ${hasMBeanRef ? 'YES' : 'no'}\nJolokia link: ${hasJolokiaLink ? 'YES' : 'no'}\nThis confirms Jolokia is likely deployed — probe /actuator/jolokia/list immediately`,
        confidence: 'High',
      });
    }
  }

  // --- Create findings ---
  for (const f of findings) {
    const slug = f.title.replace(/[^a-zA-Z0-9]/g, '').substring(0, 40);
    const dedupeKey = `detect:hunt-jolokia-jvmti:${host}:${path}:${slug}`;

    await sdk.findings.create({
      title: f.title,
      description: `Host: ${host}\nPath: ${path}\nMethod: ${request.getMethod()}\nConfidence: ${f.confidence}\n${f.detail}\nNext step: Enumerate MBeans via /jolokia/list, attempt DiagnosticCommand exec for file read, check for jvmtiAgentLoad for native agent injection. This is a critical-alert trigger — escalate immediately.\nSkill: ~/.claude/skills/insecure-management-interface/\nSkill: ~/.claude/skills/java-rmi-exploitation/`,
      reporter: 'openhunt-detect',
      request,
      dedupeKey: dedupeKey,
    });
  }
}
