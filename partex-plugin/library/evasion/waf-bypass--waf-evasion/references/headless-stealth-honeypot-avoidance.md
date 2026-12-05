# Headless Browser Stealth and Honeypot Avoidance

## Overview

Bot-detection fingerprints runtime, not network. Stealthed TLS handshake gets past WAF; then in-page JS interrogates browser environment and reports to bot-management backend. Single mismatch → CAPTCHA / soft-block / honeypot.

Covers: detection signals, stealth plugins, behavior simulation, honeypot avoidance.

## Common Headless Detection Signals

| Signal | Headless Default | Must Be |
|--------|-----------------|---------|
| `navigator.webdriver` | `true` | `false` or `undefined` |
| UA contains "HeadlessChrome" | Present | Stripped |
| `window.chrome` | Missing | Defined |
| `navigator.plugins.length` | 0 | >0 |
| `navigator.languages` | `[]` sometimes | Non-empty array |
| `chrome.runtime` | Undefined | Defined |
| `navigator.permissions.query({name:'notifications'})` | `denied` | `prompt` |
| WebGL renderer | "Google SwiftShader" | Real GPU string |
| Canvas / Audio fingerprint | Detectable defaults | Normalized |
| Mouse/touch event history | None before interaction | Present |
| `performance.now()` timing | Too clean | Realistic jitter |

Bot-manager cookies indicating block state: `_abck` (`~0~` = bot-flagged, `~xxx~` = cleared), `_dd_b`, `_pxff_*`.

## Variant 1: Stealth Plugins

### Puppeteer

```bash
npm install puppeteer puppeteer-extra puppeteer-extra-plugin-stealth
```

```javascript
const puppeteer = require('puppeteer-extra')
const StealthPlugin = require('puppeteer-extra-plugin-stealth')
puppeteer.use(StealthPlugin())

;(async () => {
  const browser = await puppeteer.launch({
    headless: 'new',
    args: ['--proxy-server=http://127.0.0.1:8080', '--ignore-certificate-errors']
  })
  const page = await browser.newPage()
  await page.goto('https://target.example.com/protected')
})()
```

Patches: `navigator.webdriver` → `undefined`, strips HeadlessChrome, populates `window.chrome` + plugins, normalizes permissions/WebGL/audio.

### Playwright

```javascript
const { chromium } = require('playwright-extra')
const stealth = require('puppeteer-extra-plugin-stealth')()
chromium.use(stealth)

;(async () => {
  const browser = await chromium.launch({
    headless: true,
    proxy: { server: 'http://127.0.0.1:8080' },
  })
  const ctx = await browser.newContext()
  const page = await ctx.newPage()
  await page.goto('https://target.example.com/protected')
})()
```

### Selenium / undetected-chromedriver

```python
import undetected_chromedriver as uc

opts = uc.ChromeOptions()
opts.add_argument('--proxy-server=http://127.0.0.1:8080')
opts.add_argument('--ignore-certificate-errors')

driver = uc.Chrome(options=opts, version_main=131)
driver.get('https://target.example.com/protected')
```

Patches `cdc_*` properties Selenium injects, masks `webdriver`, randomizes chromedriver port.

## Variant 2: Behavior Simulation

Stealth plugins handle static fingerprints. Behavior (mouse path, typing cadence, scroll) requires simulation.

```javascript
// Human-paced typing
async function humanType(page, selector, text) {
  await page.click(selector)
  for (const ch of text) {
    await page.keyboard.type(ch)
    await page.waitForTimeout(50 + Math.random() * 150)  // 50-200ms per key
  }
}

// Mouse jitter (bezier curve approach)
async function humanMouseTo(page, x, y) {
  const start = await page.evaluate(() => ({
    x: window.__lastMouseX || 0, y: window.__lastMouseY || 0
  }))
  const steps = 25 + Math.floor(Math.random() * 25)
  for (let i = 1; i <= steps; i++) {
    const t = i / steps
    const cx = (1-t)*start.x + t*x + (Math.random()-0.5)*20
    const cy = (1-t)*start.y + t*y + (Math.random()-0.5)*20
    await page.mouse.move(cx, cy)
    await page.waitForTimeout(10 + Math.random() * 20)
  }
  await page.evaluate((x, y) => { window.__lastMouseX = x; window.__lastMouseY = y; }, x, y)
}

// Human scroll
async function humanScroll(page, distance) {
  const steps = Math.ceil(Math.abs(distance) / 100)
  for (let i = 0; i < steps; i++) {
    await page.evaluate((d) => window.scrollBy(0, d), distance / steps)
    await page.waitForTimeout(80 + Math.random() * 120)
  }
}

// Idle pause before submit
await page.waitForTimeout(2000 + Math.random() * 3000)
```

DataDome/PerimeterX score: time-to-first-interaction, mouse-move before clicks, typing cadence variance, scroll depth before form interaction.

## Variant 3: Honeypot Avoidance

Invisible links/fields (`display:none`, `visibility:hidden`, `opacity:0`, off-screen, `aria-hidden=true`) flag bots that interact with them.

```javascript
// Only interact with visible links
async function visibleLinks(page) {
  return await page.$$eval('a', as => as.filter(a => {
    const s = getComputedStyle(a)
    return s.display !== 'none'
        && s.visibility !== 'hidden'
        && parseFloat(s.opacity) > 0
        && a.offsetWidth > 0 && a.offsetHeight > 0
        && a.getBoundingClientRect().top >= 0
        && !a.hasAttribute('aria-hidden')
  }).map(a => a.href))
}

// Only interact with visible inputs
async function visibleInputs(page) {
  return await page.$$eval('input', is => is.filter(i => {
    const s = getComputedStyle(i)
    return s.display !== 'none' && s.visibility !== 'hidden' && parseFloat(s.opacity) > 0
        && i.offsetParent !== null
  }))
}
```

Also avoid form fields named: `email_confirm_2`, `phone_alt`, `hp`, `_test`, `bot_check`, and elements with classes `honeypot`, `trap`, `hidden-trap`, or `left:-9999px` / `top:-9999px` CSS.

## Caido Workflow

1. Confirm endpoint blocks with default headless.
2. Apply stealth plugin → retry.
3. Add behavior simulation → retry.
4. Fix honeypot interactions → retry.
5. Once past gate: capture session cookies via Caido HTTP history → replay attack payloads through Caido directly.

Headless browser = getting past gate. Caido = exploiting what's behind it.

## Key Takeaways

- Stealth plugins handle static fingerprint surface.
- Behavioral fingerprints need active simulation — bot managers measure timing variance, not just presence.
- Honeypot links/fields are CSS-detectable; filter for `display`, `visibility`, `opacity`, `offsetParent`, `aria-hidden`.
- Combine with TLS fingerprint evasion — both layers must pass.
- Use headless to clear gate; switch to Caido for exploit-payload work.
