/**
 * OpenHunt Detection: Subdomain Takeover Indicators
 * ID: hunt-subdomain-takeover
 * Category: Cloud & Infrastructure
 * Colour: #ef4444
 * Dedup: per-host
 * Skill refs: ~/.claude/skills/subdomain-takeover/
 * Community overlap: none
 *
 * Service vulnerability status sourced from EdOverflow/can-i-take-over-xyz.
 * Last synced: 2026-03-27
 *
 * NOT VULNERABLE services are excluded from detection:
 *   AWS ELB, Acquia, Akamai, CloudFront, Desk, DreamHost, Fastly, Firebase,
 *   Fly.io, Freshdesk, GitLab, Google Cloud Storage, Google Sites, HubSpot,
 *   Instapage, Key CDN, Kinsta, MailChimp, Sendgrid, Squarespace, Statuspage,
 *   Unbounce, UserVoice, WP Engine, Zendesk
 */
export async function run({ request, response }, sdk) {
  if (!response) return;

  const host = request.getHost();
  const path = request.getPath();
  const code = response.getCode();
  const respBody = response.getBody()?.toText() ?? '';

  if ((response.getBody()?.length ?? 0) > 500000) return;

  // ── Confirmed Vulnerable Services ──────────────────────────────────────────
  // These services are confirmed takeover-able per can-i-take-over-xyz.
  // Status: Vulnerable
  const vulnerableSignatures = [
    // AWS S3
    [/NoSuchBucket/i, 'Amazon S3', 'S3 bucket does not exist — can be claimed by anyone in the same region'],
    [/The specified bucket does not exist/i, 'Amazon S3', 'S3 bucket not found — claimable'],
    // AWS Elastic Beanstalk
    [/404 Not Found[\s\S]{0,200}nginx[\s\S]{0,200}elasticbeanstalk/i, 'AWS Elastic Beanstalk', 'Elastic Beanstalk environment not found — CNAME claimable'],
    // Microsoft Azure (13 domain patterns)
    [/This web app is stopped/i, 'Azure Web App', 'Azure web app stopped — reclaimable via azurewebsites.net'],
    [/Web App - Unavailable/i, 'Azure Web App', 'Azure web app unavailable — may be reclaimable'],
    [/\.azurewebsites\.net[\s\S]{0,100}404/i, 'Azure Web App', 'Azure default 404 — app does not exist'],
    // Agile CRM
    [/Sorry, this page is no longer available\./i, 'Agile CRM', 'Agile CRM page removed — domain claimable'],
    // Airee.ru
    [/\u041E\u0448\u0438\u0431\u043A\u0430 402/i, 'Airee.ru', 'Airee.ru unpaid service — domain claimable'],
    // Anima
    [/The page you were looking for does not exist\./i, 'Anima', 'Anima app — page not found, domain claimable via animaapp.io'],
    // Bitbucket
    [/Repository not found/i, 'Bitbucket', 'Bitbucket Pages — repo not found, namespace claimable'],
    // Campaign Monitor
    [/Trying to access your account\?/i, 'Campaign Monitor', 'Campaign Monitor — account not configured for this domain'],
    // Canny
    [/Company Not Found/i, 'Canny', 'Canny — company not found, subdomain claimable'],
    [/There is no such company/i, 'Canny', 'Canny — company does not exist'],
    // Cargo Collective
    [/If you're the site owner, log in to launch this site/i, 'Cargo Collective', 'Cargo — site not launched, domain claimable'],
    // Digital Ocean
    [/Domain uses DO name servers with no records in DO/i, 'Digital Ocean', 'DigitalOcean DNS — no records configured'],
    // Discourse
    [/NXDOMAIN[\s\S]{0,100}trydiscourse/i, 'Discourse', 'Discourse — NXDOMAIN on trydiscourse.com CNAME'],
    // Gemfury
    [/404: This page could not be found\./i, 'Gemfury', 'Gemfury — page not found via furyns.com CNAME'],
    // Getresponse
    [/With GetResponse Landing Pages, lead generation/i, 'Getresponse', 'Getresponse — unclaimed landing page'],
    // Ghost
    [/Site unavailable/i, 'Ghost', 'Ghost — site unavailable, domain claimable via ghost.io'],
    [/Failed to resolve DNS path/i, 'Ghost', 'Ghost — DNS resolution failed'],
    // HatenaBlog
    [/404 Blog is not found/i, 'HatenaBlog', 'HatenaBlog — blog not found, subdomain claimable'],
    // Help Juice
    [/We could not find what you're looking for\./i, 'Help Juice', 'Help Juice — page not found via helpjuice.com'],
    // Help Scout
    [/No settings were found for this company:/i, 'Help Scout', 'Help Scout — no company settings, domain claimable via helpscoutdocs.com'],
    // Helprace
    [/Alias not configured/i, 'Helprace', 'Helprace — alias not configured, domain claimable'],
    // JetBrains YouTrack
    [/is not a registered InCloud YouTrack/i, 'JetBrains YouTrack', 'YouTrack InCloud — instance not registered, claimable via youtrack.cloud'],
    // LaunchRock
    [/It looks like you may have taken a wrong turn/i, 'LaunchRock', 'LaunchRock — page not found via launchrock.com'],
    // Ngrok
    [/Tunnel .*\.ngrok\.io not found/i, 'Ngrok', 'Ngrok — tunnel not found, subdomain claimable'],
    // Pantheon
    [/404 error unknown site/i, 'Pantheon', 'Pantheon — unknown site, domain claimable'],
    [/The gods are wise/i, 'Pantheon', 'Pantheon — default error page'],
    // Pingdom
    [/Sorry, couldn't find the status page/i, 'Pingdom', 'Pingdom — status page not found'],
    // Readme.io
    [/The creators of this project are still working/i, 'Readme.io', 'Readme.io — project not ready, domain claimable'],
    // Readthedocs
    [/The link you have followed or the URL/i, 'Readthedocs', 'Read the Docs — project not found'],
    // Short.io
    [/Link does not exist/i, 'Short.io', 'Short.io — link not found, domain claimable'],
    // SmartJobBoard
    [/This job board website is either expired/i, 'SmartJobBoard', 'SmartJobBoard — expired board, IP 52.16.160.97 claimable'],
    // Strikingly
    [/PAGE NOT FOUND\./i, 'Strikingly', 'Strikingly — page not found via strikinglydns.com'],
    // Surge.sh
    [/project not found/i, 'Surge.sh', 'Surge — project not deployed, subdomain claimable'],
    // SurveySparrow
    [/Account not found\./i, 'SurveySparrow', 'SurveySparrow — account not found via surveysparrow.com'],
    // Uberflip
    [/The URL you've accessed does not provide a hub/i, 'Uberflip', 'Uberflip — hub not found via read.uberflip.com'],
    // Uptimerobot
    [/page not found[\s\S]{0,100}uptimerobot/i, 'Uptimerobot', 'UptimeRobot — page not found via stats.uptimerobot.com'],
    // WordPress.com
    [/Do you want to register .*\.wordpress\.com/i, 'WordPress.com', 'WordPress.com — subdomain available for registration'],
    // Worksites
    [/Hello! Sorry, but the website you're looking/i, 'Worksites', 'Worksites — domain not configured via worksites.net'],
  ];

  // ── Edge Case Services ─────────────────────────────────────────────────────
  // These services have conditional vulnerability — takeover may or may not be
  // possible depending on the provider's current configuration, account state,
  // or additional verification requirements. Flagged as Medium confidence.
  const edgeCaseSignatures = [
    // GitHub Pages — edge case: requires matching repo name
    [/There isn't a GitHub Pages site here/i, 'GitHub Pages', 'CNAME to GitHub Pages with no repo — takeover possible if matching username/org available'],
    // Heroku — edge case: app name may be reserved
    [/No such app/i, 'Heroku', 'Heroku — app not found, takeover possible if app name is not reserved'],
    [/herokucdn\.com\/error-pages/i, 'Heroku', 'Heroku error page — app may be unclaimed'],
    // Shopify — edge case: requires Shopify verification
    [/Sorry, this shop is currently unavailable/i, 'Shopify', 'Shopify — store not configured, takeover may require Shopify domain verification'],
    // Netlify — edge case: requires domain verification since 2020
    [/Not Found - Request ID/i, 'Netlify', 'Netlify — site not found, takeover may require domain verification'],
    // Tumblr — edge case
    [/There's nothing here/i, 'Tumblr', 'Tumblr — custom domain not configured, takeover may be possible'],
    [/Whatever you were looking for/i, 'Tumblr', 'Tumblr — page not found'],
    // Vercel — edge case: project name must match
    [/The deployment you are trying to reach does not exist/i, 'Vercel', 'Vercel — deployment not found, takeover possible if project name available'],
    [/DEPLOYMENT_NOT_FOUND/i, 'Vercel', 'Vercel — deployment not found'],
    // Webflow — edge case
    [/The page you are looking for[\s\S]{0,50}doesn't exist/i, 'Webflow', 'Webflow — page not found, takeover may be possible'],
    // Wix — edge case
    [/Looks Like This Domain Isn't Connected/i, 'Wix', 'Wix — domain not connected, takeover may be possible'],
    // Intercom — edge case
    [/Uh oh\. That page doesn't exist/i, 'Intercom', 'Intercom — page not found'],
    // Landingi — edge case
    [/It looks like you're lost/i, 'Landingi', 'Landingi — page not found'],
    // Mashery — edge case
    [/Unrecognized domain/i, 'Mashery', 'Mashery — unrecognized domain'],
    // Smartling — edge case
    [/Domain is not configured/i, 'Smartling', 'Smartling — domain not configured'],
    // Tilda — edge case
    [/Please renew your subscription/i, 'Tilda', 'Tilda — expired subscription, may be claimable'],
    // Frontify — edge case
    [/Oops.*looks like you got lost/i, 'Frontify', 'Frontify — page not found'],
  ];

  // ── NOT VULNERABLE — these are EXCLUDED from detection ─────────────────────
  // The following services are confirmed NOT vulnerable per can-i-take-over-xyz
  // and must NOT generate findings:
  //
  //   AWS ELB, Acquia, Akamai, CloudFront, Desk, DreamHost, Fastly, Firebase,
  //   Fly.io, Freshdesk, GitLab, Google Cloud Storage, Google Sites, HubSpot,
  //   Instapage, Key CDN, Kinsta, MailChimp, Sendgrid, Squarespace, Statuspage,
  //   Unbounce, UserVoice, WP Engine, Zendesk

  // Check confirmed vulnerable services first (High confidence)
  for (const [pattern, provider, note] of vulnerableSignatures) {
    if (pattern.test(respBody)) {
      const dedupeKey = `detect:hunt-subdomain-takeover:${host}`;

      await sdk.findings.create({
        title: `DETECT: Subdomain Takeover — ${provider}`,
        description: `Host: ${host}\nPath: ${path}\nStatus: ${code}\nProvider: ${provider}\nConfidence: High\nStatus: Vulnerable (confirmed per can-i-take-over-xyz)\nEvidence: Response matches ${provider} unclaimed resource signature\nNote: ${note}\nNext step: Verify DNS CNAME target, then attempt to claim the resource on the provider.\nSkill: ~/.claude/skills/subdomain-takeover/`,
        reporter: 'openhunt-detect',
        request,
        dedupeKey: dedupeKey,
      });
      return;
    }
  }

  // Check edge case services (Medium confidence)
  for (const [pattern, provider, note] of edgeCaseSignatures) {
    if (pattern.test(respBody)) {
      const dedupeKey = `detect:hunt-subdomain-takeover:${host}`;

      await sdk.findings.create({
        title: `DETECT: Subdomain Takeover (Edge Case) — ${provider}`,
        description: `Host: ${host}\nPath: ${path}\nStatus: ${code}\nProvider: ${provider}\nConfidence: Medium\nStatus: Edge Case — takeover may or may not be possible depending on provider verification\nEvidence: Response matches ${provider} unclaimed resource signature\nNote: ${note}\nNext step: Verify DNS CNAME target. Check provider-specific claim requirements — some providers now require domain verification. Confirm exploitability before reporting.\nSkill: ~/.claude/skills/subdomain-takeover/`,
        reporter: 'openhunt-detect',
        request,
        dedupeKey: dedupeKey,
      });
      return;
    }
  }
}
