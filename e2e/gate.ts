import AxeBuilder from '@axe-core/playwright';
import { expect, type Page } from '@playwright/test';
import { auditContrast, formatContrastFailures } from './contrast';
import { auditControlNames, formatControlNameFailures } from './control-names';
import { auditNonText } from './nontext';
import { NONTEXT_BASELINE } from './nontext-baseline';
import { assertThisLab } from './identity';

export const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

/** A phone-width viewport, for the WCAG 1.4.10 reflow half of the gate. */
export const NARROW = { width: 380, height: 800 };

/**
 * Shared machinery for the WCAG gate.
 *
 * Copied from `crypto-lab-schnorr-forge/e2e/gate.ts` — §4.1 of the master
 * template names it as the one gate verified clean on every known oracle
 * defect — with this lab's own `boot()` and drive, and every lab-specific
 * passage rewritten for what this page renders.
 *
 * Five rules govern everything here, and each one corrects something the
 * retired template gate did:
 *
 *  1. NOTHING IS INJECTED INTO THE PAGE BEFORE A SCAN. The old spec pushed
 *     `animation:none!important; transition:none!important` through
 *     `addStyleTag`. That BYPASSES this lab's own
 *     `@media (prefers-reduced-motion: reduce)` block instead of exercising it,
 *     so the one rendering a reduced-motion reader actually gets — this lab's
 *     `.reveal` stepper animation cancelled by the stylesheet's own rule —
 *     was never once the rendering that got scanned. This gate sets the
 *     preference through `emulateMedia`, asserts from inside the page that it
 *     took effect (`test.use({ reducedMotion })` silently does nothing on
 *     Playwright 1.61.1), and injects nothing.
 *
 *  2. IT FORCED EVERY PANEL VISIBLE FROM SCRIPT. The old drive stripped every
 *     `[hidden]` attribute and set every `<details>.open` by JS before its only
 *     scan. Stripping `hidden` puts all six tabpanels on screen AT ONCE — a
 *     rendering no reader can reach, which axe then scans instead of the real
 *     one. Here it would do worse: these panels render LAZILY, so a panel
 *     whose tab was never clicked is not merely hidden but EMPTY, and
 *     stripping `hidden` would expose five empty regions and report them
 *     perfectly accessible. Script-opening the disclosures means the SHUT
 *     state, which is what every reader arrives at, was never scanned at
 *     all. This gate switches
 *     tabs by clicking them and opens each disclosure through its `<summary>`,
 *     which is the route a reader has, and scans before and after.
 *
 *  3. IT DROVE BLIND AND THEN THREW THE STATES AWAY. The old drive clicked
 *     every button whose label matched a regex, swallowed every failure with
 *     `.catch(() => {})`, waited a fixed 120ms per tab, and scanned ONCE at the
 *     end — so the malformed-connection-ID rendering, the retired-evidence
 *     states, all seven of exhibit 6's breaks and all five of the stepper's
 *     intermediate states would be overwritten before anything measured them,
 *     and a click that silently did nothing would look identical to one that
 *     worked. This drive names every
 *     control it touches, asserts a real completion signal after each, and
 *     scans after every step, at both 1280 and 380 pixels wide.
 *
 *  4. `violations` IS NOT THE WHOLE ORACLE. See `scan`. The surfaces that carry
 *     this lab's meaning — all four `.verdict-*` tones, the
 *     `.negative-claim` box, the `.f-sample` and `.f-changed` hex tints, the
 *     hero aside and the shared top bar's `color-mix()` ink — are all
 *     `color-mix()` fills axe files under `incomplete` rather than judging. So
 *     is an `aria-label` on a role-less element.
 *
 *  5. IT HAD NO REFLOW, NON-TEXT-CONTRAST OR GENERATED-CONTENT ORACLE. The old
 *     spec hand-rolled one luminance check over two input selectors, reading
 *     the DECLARED `border-top-color` and `background-color` — blind to
 *     `color-mix()`, to composited backdrops, to every `.btn` and `.tab-btn`,
 *     and to all states past first paint.
 *     `nontext.ts` replaces it with a measured oracle over every control at
 *     every driven state, and `expectNoHorizontalOverflow` adds the 1.4.10
 *     check axe has no rule for.
 */

/**
 * Wait for every running animation and transition to drain.
 *
 * Two rAFs are not enough. A transition sampled mid-flight has a colour that
 * exists in no state of the page, and axe will happily report it: elsewhere in
 * this fleet that produced a phantom 2.00:1 failure on a button whose settled
 * ratio is 9:1. Transitions also drain in waves rather than in one batch, so a
 * poll for "nothing running right now" can exit through a gap between waves —
 * hence six consecutive quiet frames rather than one.
 *
 * Bounded three ways, because a gate that can hang is a gate nobody runs:
 * animations that never finish (`iterations: Infinity`) are excluded from the
 * quiescence test rather than waited on, a wall-clock budget inside the page
 * gives up and proceeds, and Playwright's own timeout is the backstop.
 *
 * Under the reduced motion this gate asserts, `style.css`'s reduced-motion
 * block cancels the `.reveal` animation and every transition INSIDE `#app`, so
 * `getAnimations()` is normally empty and this returns on the sixth frame. It
 * stays because that block is deliberately scoped to `#app` so it does not
 * fight the always-dark shared top bar — which means the bar's own `.cl-btn`
 * transitions really can still run.
 */
export async function settle(page: Page, budgetMs = 4000): Promise<void> {
  await page.waitForFunction(
    (budget: number) => {
      const w = window as unknown as { __quietFrames?: number; __settleStart?: number };
      if (w.__settleStart === undefined) w.__settleStart = performance.now();
      const done = (): boolean => {
        w.__quietFrames = 0;
        w.__settleStart = undefined;
        return true;
      };
      const running = document.getAnimations().filter((a) => {
        if (a.playState !== 'running') return false;
        const timing = a.effect?.getComputedTiming?.();
        // An infinite decorative animation never drains; waiting on it hangs.
        return timing?.iterations !== Infinity;
      });
      w.__quietFrames = running.length === 0 ? (w.__quietFrames ?? 0) + 1 : 0;
      if (w.__quietFrames >= 6) return done();
      if (performance.now() - (w.__settleStart ?? 0) > budget) return done();
      return false;
    },
    budgetMs,
    { timeout: 20_000, polling: 'raf' }
  );
}

/**
 * Assert that reduced motion left the page visible, not merely un-animated.
 *
 * The failure mode this guards against is an element whose only route to its
 * visible state is an animation, in a stylesheet whose reduced-motion block
 * cancels that animation without restoring its end state — the element then
 * renders at `opacity: 0` for every reader with the preference set. This lab
 * has that shape in miniature: `@keyframes reveal` starts at `opacity: 0.35`,
 * and the stepper stage that has just completed rides it. The reduced-motion
 * block cancels it with `animation: none !important`, which restores the
 * static `opacity: 1` — correct today, and this assertion is what makes that a
 * measurement rather than a reading. It catches the more dangerous version
 * too: a `from { opacity: 0 }` reveal whose end state is never painted leaves
 * content scanned invisible.
 *
 * `aria-hidden` subtrees are excluded; what this lab hides is the bracketed
 * ASCII markers beside their own words — see `contrast.ts`.
 */
async function expectNotBlank(page: Page, label: string): Promise<void> {
  const invisible = await page.evaluate(() => {
    const out: string[] = [];
    for (const el of Array.from(document.querySelectorAll('body *'))) {
      const own = Array.from(el.childNodes)
        .filter((n) => n.nodeType === Node.TEXT_NODE)
        .map((n) => n.textContent ?? '')
        .join('')
        .trim();
      if (!own) continue;
      // Deliberately hidden subtrees are not "blank", they are closed.
      if (!(el as HTMLElement).checkVisibility?.({ checkVisibilityCSS: true })) continue;
      if (el.closest('[aria-hidden="true"]')) continue;
      let effective = 1;
      let node: Element | null = el;
      while (node) {
        effective *= parseFloat(getComputedStyle(node).opacity);
        node = node.parentElement;
      }
      if (effective === 0) {
        out.push(`${el.tagName.toLowerCase()}.${(el.getAttribute('class') ?? '').trim()}`);
      }
    }
    return Array.from(new Set(out));
  });
  expect(invisible, `no visible text may render at opacity 0 in state: ${label}`).toEqual([]);
}

/**
 * Uncaught page errors and console errors, collected from the moment the page
 * is created. Every panel here renders synchronously at first activation, so a
 * renderer that throws leaves that tabpanel EMPTY — and an empty region is
 * exactly what a scan reports as perfectly accessible. Attach before `boot`,
 * assert after the drive.
 */
export function watchPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(`console.error: ${m.text()}`);
  });
  return errors;
}

/**
 * Exactly one banner landmark.
 *
 * The shared `.cl-topbar` carries an explicit `role="banner"`. This lab's own
 * hero is a `<div class="cl-hero">`, not a `<header>`, so nothing here implies
 * a second banner today — but the shared bar's `dedupeBanner()` exists because
 * other labs in this fleet DID ship one, and the hero markup is the part of
 * this page most likely to be re-templated from a lab that uses `<header>`.
 * Asserting the OUTCOME rather than the markup is what catches that edit.
 */
export async function assertSingleBanner(page: Page): Promise<void> {
  const banners = await page.evaluate(() => {
    const scoped = new Set(['MAIN', 'ARTICLE', 'ASIDE', 'NAV', 'SECTION']);
    const isBanner = (el: Element): boolean => {
      if (el.getAttribute('role') === 'banner') return true;
      if (el.tagName !== 'HEADER') return false;
      if (el.getAttribute('role')) return false; // explicit non-banner role wins
      for (let p = el.parentElement; p; p = p.parentElement) if (scoped.has(p.tagName)) return false;
      return true;
    };
    return [...document.querySelectorAll('header,[role="banner"]')].filter(isBanner).length;
  });
  expect(banners, 'exactly one banner landmark').toBe(1);
}

/**
 * List semantics survive their styling.
 *
 * This lab has several lists styled `list-style: none`: the HKDF derivation
 * ladder (`ol.ladder`), the receiver's five steps, the observer's walk, and
 * every hex view's field legend (`ul.hexview-legend`). That declaration is
 * exactly the one that makes Safari and VoiceOver DROP a list's implicit role,
 * so each carries an explicit `role="list"` with `role="listitem"` children —
 * here, unlike most of this fleet, an explicit role on a list is the fix
 * rather than the defect.
 *
 * What is asserted is therefore the SHAPE of that fix: any explicit role on a
 * `ul`/`ol` must be `list` (any other value orphans every `<li>` under it),
 * and a `role="list"` must never sit on an empty element, because axe applies
 * `aria-required-children` to the explicit role and fails it the day a hex
 * view renders with no field spans — which exhibit 6 can do, since a break
 * that changes no bytes produces an empty legend. Roles are assigned through
 * an element-creation helper here, so ask the DOM rather than grepping the
 * source.
 */
export async function assertListSemantics(page: Page): Promise<void> {
  const broken = await page.$$eval('ul[role], ol[role]', (els) =>
    els
      .filter((e) => e.getAttribute('role') !== 'list' || e.children.length === 0)
      .map(
        (e) =>
          `${e.tagName.toLowerCase()}[role=${e.getAttribute('role')}] with ${e.children.length} children`
      )
  );
  expect(
    broken,
    'an explicit non-list role on a list deletes its semantics; an empty role="list" fails aria-required-children'
  ).toEqual([]);
}

/**
 * Load the page in a known theme with reduced motion actually in effect, and
 * assert the structure every scan relies on is really on the page.
 *
 * `test.use({ reducedMotion })` and the `reducedMotion` key in
 * `playwright.config.ts` are measured no-ops on Playwright 1.61.x, so the
 * emulation is applied imperatively BEFORE navigation and then ASSERTED from
 * inside the page. This lab's only animation is the stepper's `.reveal`, which
 * its stylesheet cancels under the preference; the assertion is the difference
 * between scanning the reduced-motion rendering and merely believing we did.
 *
 * THIS FUNCTION ASSERTS STRUCTURE AND NEVER PRODUCT COPY (§4.1a). It runs
 * before EVERY test that imports it, so one assertion here fails all of them
 * at once, under whatever name those tests carry. On 2026-09-26
 * crypto-lab-mceliece-gate changed one textarea's default string; its gate.ts
 * still asserted the old sentence, boot() threw, both axe runs failed, the
 * deploy was skipped, and the step that went red was called "Accessibility
 * gate" while four of its six a11y tests had passed. For three days the live
 * site served security claims that `main` had already corrected.
 *
 * So: counts, `[hidden]`/`toBeEmpty()` on lazily-rendered panels, a skip link
 * whose target exists, no theme control, `details[open]` at zero, and defaults
 * matching a SHAPE. What a string SAYS belongs in `e2e/claims.spec.ts`, where
 * a failure names copy as the subject.
 */
export async function boot(page: Page, theme: 'dark' | 'light'): Promise<void> {
  // A click on a control that never becomes actionable otherwise burns the
  // whole test timeout and reports nothing useful. 20s turns that silent hang
  // into a named failure naming the locator.
  page.setDefaultTimeout(20_000);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.addInitScript((t) => localStorage.setItem('theme', t), theme);
  /* Not page.goto: a suite that navigates and starts asserting cannot
   * tell this lab's server from anyone else's. See e2e/identity.ts. */
  await assertThisLab(page, '.');
  expect(
    await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches),
    'reduced-motion emulation must actually be in effect',
  ).toBe(true);
  await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
  await assertSingleBanner(page);
  await assertListSemantics(page);

  // ── The page really rendered ────────────────────────────
  await expect(page.locator('main')).toHaveCount(1);
  await expect(page.locator('h1')).toHaveCount(1);
  await expect(page.locator('.tab-btn')).toHaveCount(6);

  // The shared skip link points at an id that exists. axe's skip-link rule is
  // best-practice, not WCAG-tagged, so `withTags` never runs it — a skip link
  // aimed at a missing element is exactly what a green axe run says nothing
  // about.
  await expect(page.locator('a.cl-skip-link')).toHaveAttribute('href', '#app');
  await expect(page.locator('#app')).toHaveCount(1);

  // Dark is the only theme, so the page must carry no theme control at all —
  // not the shared bar's, which was removed, and not a lab-local one. The
  // shared CSS hides any lab toggle with `display:none !important`, which
  // would leave a dead-but-known element; asserting the count at zero catches
  // the day one is added without going through that list.
  await expect(
    page.locator(
      '#theme-toggle, #themeToggle, .theme-toggle, .theme-toggle-btn, [data-theme-toggle]',
    ),
  ).toHaveCount(0);
  await expect(page.locator('#cl-theme-toggle')).toHaveCount(0);

  // ── The arrival state: exhibit 1 active and ALREADY DERIVED ─────────
  // `renderKeysPanel` derives at mount, so first paint carries a real verdict,
  // the eight-step ladder and all six key values. The other five panels are
  // lazily rendered: hidden AND EMPTY until their tab is first activated —
  // asserted, because "empty" is this lab's tell that a renderer threw, and an
  // empty region is exactly what a scan reports as perfectly accessible.
  // STRUCTURE, not copy: a verdict is PRESENT and carries its marker. What it
  // says is a claim about this lab's wording and lives in claims.spec.ts.
  await expect(page.locator('#panel-keys [data-verdict="keys-derivation"]')).toBeVisible();
  await expect(page.locator('#panel-keys .ladder-step')).toHaveCount(8);
  await expect(page.locator('#panel-keys [data-claim="keys-client-key"]')).toBeVisible();
  for (const id of ['seal', 'hide', 'observer', 'others', 'break']) {
    await expect(page.locator(`#panel-${id}`)).toBeHidden();
    await expect(page.locator(`#panel-${id}`)).toBeEmpty();
  }

  // ── Every shipped control default ───────────────────────
  // A SHAPE, not a value: a hex connection ID of 8 to 20 bytes is structural.
  // WHICH connection ID it is, is a claim — claims.spec.ts owns that.
  await expect(page.locator('#cid-input')).toHaveValue(/^[0-9a-f]{16,40}$/);
  await expect(page.locator('#cid-input')).toHaveAttribute('aria-invalid', 'false');
  await expect(page.locator('#derive-btn')).toBeEnabled();

  // ── Disclosures ship shut ────────────────────────────
  await expect(page.locator('#panel-keys details[open]')).toHaveCount(0);

  await settle(page);
  await expectNotBlank(page, `${theme} first paint`);
}

/**
 * Assert the page does not require horizontal scrolling.
 *
 * WCAG 1.4.10 (Reflow, AA). axe has no rule for this at all. This lab's long
 * values are 64-byte hex runs — every `.field-value` and `.eq-derivation`
 * relies on `overflow-wrap: anywhere` instead of a scroll region, and the
 * `.sig-pair` grid collapses to one column at 640px — so the shapes at risk
 * are a new unwrapped `<code>` run or a grid item whose automatic minimum size
 * is the min-content of a 128-char line. At 380px that is precisely what this
 * check exists to catch.
 */
export async function expectNoHorizontalOverflow(page: Page, label: string): Promise<void> {
  const overflow = await page.evaluate(() => {
    const doc = document.documentElement;
    if (doc.scrollWidth <= doc.clientWidth) return null;

    // Only elements that actually push the DOCUMENT sideways are culprits. A
    // wide box inside an `overflow: auto` wrapper has a huge bounding rect but
    // is clipped by its scroller and contributes nothing to the document's
    // scroll width — naming it sends you off fixing the wrong element.
    const clipped = (el: Element): boolean => {
      // An absolutely positioned box is clipped by its CONTAINING BLOCK, not by
      // the nearest scroller, so skip ancestors that do not establish one.
      const pos = getComputedStyle(el).position;
      if (pos === 'fixed') return false;
      let needPositioned = pos === 'absolute';
      let n = el.parentElement;
      while (n && n !== doc) {
        const style = getComputedStyle(n);
        if (needPositioned) {
          if (
            style.position === 'static' &&
            style.transform === 'none' &&
            style.filter === 'none' &&
            style.perspective === 'none' &&
            !style.contain.includes('paint') &&
            !style.contain.includes('layout')
          ) {
            n = n.parentElement;
            continue;
          }
          needPositioned = false;
        }
        const ox = style.overflowX;
        if (ox === 'auto' || ox === 'scroll' || ox === 'hidden' || ox === 'clip') return true;
        n = n.parentElement;
      }
      return false;
    };

    const over = Array.from(document.querySelectorAll('body *'))
      .map((el) => ({ el, r: el.getBoundingClientRect() }))
      .filter((x) => x.r.width > 0 && x.r.right > doc.clientWidth + 1)
      .sort((a, b) => b.r.right - a.r.right);
    const widest = over.filter((x) => !clipped(x.el))[0] ?? over[0];
    return {
      scrollWidth: doc.scrollWidth,
      clientWidth: doc.clientWidth,
      widest: widest
        ? `${clipped(widest.el) ? '[clipped] ' : ''}${widest.el.tagName.toLowerCase()}${widest.el.id ? '#' + widest.el.id : ''}` +
          `${widest.el.getAttribute('class') ? '.' + widest.el.getAttribute('class')!.trim().split(/\s+/).join('.') : ''}` +
          ` @${Math.round(widest.r.width)}px right=${Math.round(widest.r.right)}`
        : '(none identified)',
    };
  });
  expect(overflow, `page must not scroll horizontally in state: ${label}`).toBeNull();
}

/**
 * Every scrolling container must be operable from the keyboard (WCAG 2.1.1).
 * If it holds no focusable content it needs `tabindex="0"`, so it becomes a
 * focus target arrow keys can then scroll.
 *
 * This lab currently avoids scrollers on purpose — long hex wraps via
 * `overflow-wrap: anywhere` — so the assertion is usually vacuous here. It
 * runs at every state anyway, because the requirement MATERIALISES the moment
 * someone reaches for `overflow-x: auto` on a wide value or table (the
 * stylesheet already carries an unused `.table-wrap` rule inviting exactly
 * that), and a scroller born without a keyboard route is invisible to axe.
 */
export async function expectScrollersReachable(page: Page, label: string): Promise<void> {
  const unreachable = await page.evaluate(() => {
    const FOCUSABLE = 'a[href],button,input,select,textarea,summary,[tabindex]:not([tabindex="-1"])';
    return Array.from(document.querySelectorAll<HTMLElement>('body *'))
      .filter((el) => el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1)
      .filter((el) => {
        const cs = getComputedStyle(el);
        return ['auto', 'scroll'].includes(cs.overflowX) || ['auto', 'scroll'].includes(cs.overflowY);
      })
      .filter((el) => el.tabIndex < 0 && !el.querySelector(FOCUSABLE))
      .map(
        (el) =>
          `${el.tagName.toLowerCase()}.${(el.getAttribute('class') ?? '').trim()}` +
          ` (${el.scrollWidth}x${el.scrollHeight} in ${el.clientWidth}x${el.clientHeight})`
      );
  });
  expect(
    Array.from(new Set(unreachable)),
    `scrolling regions with no keyboard route in state: ${label}`
  ).toEqual([]);
}

/**
 * Nothing may be focusable while it paints nothing (WCAG 2.4.3 / 2.4.7).
 *
 * `opacity: 0` with `pointer-events: none` is NOT hiding: the element keeps
 * `tabIndex: 0`, so a keyboard reader tabs to a control that is not on screen
 * and the focus ring lands nowhere. `display: none` and `visibility: hidden`
 * DO remove an element from the tab order, so those are skipped rather than
 * flagged — the failure is specifically the invisible-but-tabbable pair. The
 * `hidden` tabpanels here take the `display: none` route, which is why five
 * panels' worth of buttons are legitimately absent from the tab order.
 *
 * Off-screen-but-focusable is the WCAG-sanctioned skip-link idiom and is
 * deliberately not flagged: the shared skip link parks at `top:-3rem` with
 * full opacity and slides in on focus. The drive scans it focused.
 */
export async function expectNoInvisibleFocusTargets(page: Page, label: string): Promise<void> {
  const bad = await page.evaluate(() => {
    const FOCUSABLE = 'a[href],button,input,select,textarea,summary,[tabindex]:not([tabindex="-1"])';
    const out: string[] = [];
    for (const el of Array.from(document.querySelectorAll<HTMLElement>(FOCUSABLE))) {
      if (el.tabIndex < 0) continue;
      // display:none / visibility:hidden already remove it from the tab order.
      if (!el.checkVisibility?.({ checkVisibilityCSS: true })) continue;
      let effective = 1;
      for (let n: Element | null = el; n; n = n.parentElement) {
        effective *= parseFloat(getComputedStyle(n).opacity);
      }
      const r = el.getBoundingClientRect();
      if (effective !== 0 && r.width > 0 && r.height > 0) continue;
      // Confirm it really is reachable rather than inferring it.
      const before = document.activeElement;
      el.focus();
      const took = document.activeElement === el;
      (before as HTMLElement | null)?.focus?.();
      if (took) {
        out.push(
          `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}.${(el.getAttribute('class') ?? '').trim()}` +
            ` (opacity ${effective}, ${Math.round(r.width)}x${Math.round(r.height)})`
        );
      }
    }
    return Array.from(new Set(out));
  });
  expect(bad, `focusable elements that paint nothing in state: ${label}`).toEqual([]);
}

/**
 * When `A11Y_COLLECT` is set, `scan` records failures instead of throwing.
 *
 * A strict gate reports the first failing assertion in the first failing state
 * and stops, so a page with defects in several states needs one full run per
 * defect to enumerate them. The collection pass turns that into a single run.
 * It is a debugging aid only: `A11Y_COLLECT` is never set in CI, and a run
 * with it set prints every finding as it happens and then fails at the end, so
 * a green collection run cannot be mistaken for a green gate.
 */
const COLLECTING = !!process.env.A11Y_COLLECT;
const collected: string[] = [];

function record(entry: string): void {
  collected.push(entry);
  // Printed as it happens, not only at the end: a hard assertion later in the
  // drive would otherwise abort the test before anything collected so far was
  // ever shown.
  console.log(`\n[A11Y_COLLECT #${collected.length}] ${entry}`);
}

export function softExpect(actual: unknown, message: string, expected: unknown): void {
  if (!COLLECTING) {
    expect(actual, message).toEqual(expected);
    return;
  }
  try {
    expect(actual, message).toEqual(expected);
  } catch {
    record(`${message}\n  ${JSON.stringify(actual, null, 2)}`);
  }
}

/**
 * Fail the test if the collection pass recorded anything. Without this a
 * collection run would end green, and a green collection run is
 * indistinguishable from a green gate — which is the exact confusion the whole
 * exercise exists to remove.
 */
export function reportCollected(): void {
  if (!COLLECTING) return;
  expect(collected, `A11Y_COLLECT recorded ${collected.length} failure(s)`).toEqual([]);
}

async function soft(fn: () => Promise<void>): Promise<void> {
  if (!COLLECTING) return fn();
  try {
    await fn();
  } catch (e) {
    // Generous, not 900: a truncated oracle dump is how a second and third
    // finding in the same state get missed on a collection pass.
    record(String(e).slice(0, 6000));
  }
}

/**
 * WCAG 1.4.11 and generated content, ratcheted against a per-repo baseline.
 *
 * Neither class has ANY other oracle: axe has no rule for non-text contrast,
 * and the arithmetic text walk cannot reach a control's boundary or a
 * `::before` glyph, because a pseudo-element is not an element and owns no
 * text node.
 *
 * IT IS CALLED FROM `scan()`, deliberately and not by accident. Fleet-wide
 * this oracle had been called from inside a soft wrapper AFTER its
 * `if (!COLLECTING) return` guard — so in a strict run, which is every run in
 * CI and every run anyone reads as a pass, the guard returned first and
 * `nontext.ts` never executed at all. Thirteen repos certified themselves
 * clean on an oracle that had never looked. Calling it here means it runs at
 * every driven state, including `:hover`, and this repo's baseline was
 * captured by that live path.
 *
 * A check that merely logs is not a gate, so it ratchets: anything NOT in the
 * baseline fails, anything in the baseline that got WORSE fails, and anything
 * in the baseline that has been FIXED fails until its entry is deleted. That
 * last rule is what stops the allowlist becoming a permanent exemption.
 */
const nonTextSeen = new Set<string>();

export async function expectNoNewNonTextFailures(page: Page, label: string): Promise<void> {
  const found = await auditNonText(page);
  // Capture mode: emit every finding and assert nothing, so a baseline can be
  // generated by the SAME path that checks it.
  if (process.env.NT_BASELINE_CAPTURE) {
    for (const f of found) {
      console.log(`NTCAP|${f.kind}|${f.selector}|${f.ratio}|${f.required}|${/POSITIONED/.test(f.detail)}`);
    }
    return;
  }
  const problems: string[] = [];
  for (const f of found) {
    const key = `${f.kind}|${f.selector}`;
    nonTextSeen.add(key);
    const base = NONTEXT_BASELINE[key];
    if (!base) {
      problems.push(`NEW ${f.ratio}:1 (needs ${f.required}:1) [${f.kind}] ${f.selector} — ${f.detail}`);
    } else if (f.ratio < base.ratio - 0.01) {
      problems.push(`WORSE ${f.selector}: ${f.ratio}:1, baseline recorded ${base.ratio}:1`);
    }
  }
  expect(problems, `new or worsened non-text contrast in state: ${label}`).toEqual([]);
}

/**
 * Fail if a baselined finding never appeared during the whole drive.
 *
 * It has either been fixed — in which case delete the entry, which is the
 * point — or the drive stopped reaching the state that shows it, which is a
 * coverage regression worth knowing about. Call once, after `driveAllStates`.
 */
export function expectBaselineNotStale(): void {
  const unseen = Object.keys(NONTEXT_BASELINE).filter((k) => !nonTextSeen.has(k));
  expect(
    unseen,
    'baselined non-text findings that no longer appear — delete them from nontext-baseline.ts (or restore the drive state that showed them)'
  ).toEqual([]);
}

/**
 * Scan the page as it currently stands.
 *
 * Nine assertions, because axe's `violations` array alone is not a complete
 * oracle:
 *
 *  - reduced-motion end state — see `expectNotBlank`.
 *  - `violations` — the usual WCAG A/AA rule failures, plus four landmark
 *    best-practice rules `withTags` does not run on its own.
 *  - `incomplete` — axe's "could not decide" bucket, which never reaches the
 *    violations array. The one rule id allowed to remain incomplete is
 *    `color-contrast`, and only because the next assertion computes those
 *    ratios arithmetically — which matters here because the surfaces carrying
 *    this lab's meaning are `color-mix()` fills axe cannot resolve: all four
 *    verdict tones, the negative-claim box, the hex sample and difference
 *    tints, the hero aside and the shared bar's ink. Everything else in that
 *    bucket is a real result axe simply could not finish — including
 *    `aria-prohibited-attr`, which is where an `aria-label` on a role-less
 *    element hides. This page leans on getting that right: every hex view and
 *    the WebCrypto table pair an `aria-label` with `role="region"`, and every
 *    live output pairs one with `role="status"`. Drop a role and the label is
 *    silently discarded.
 *  - arithmetic contrast — composite-aware WCAG 1.4.3 over every text node.
 *  - the same walk over `aria-hidden` content with the exemption lifted —
 *    SC 1.4.3 is about what a reader SEES; see `contrast.ts` for what this
 *    lab hides and why it is measured anyway.
 *  - non-text contrast and generated content — SC 1.4.11, ratcheted; see
 *    `expectNoNewNonTextFailures`. This is the only oracle that judges a
 *    control's boundary against the surface OUTSIDE it.
 *  - keyboard reachability of scrolling regions — WCAG 2.1.1.
 *  - no focusable element that paints nothing — WCAG 2.4.3/2.4.7.
 *  - reflow — WCAG 1.4.10, which axe has no rule for at all.
 */
/**
 * Observers called at every scanned state, after the page has settled.
 *
 * `verdict-coverage.spec.ts` needs to see every marker the lab renders ANYWHERE
 * in the drive, and markers do not survive it: each panel is rebuilt on
 * interaction and the drive ends back on exhibit 1, so a spec that looked at
 * the DOM before and after `driveAllStates` saw neither exhibit 6's trace rows
 * nor the observer's refused branch. It reported them as never rendered, which
 * the ratchet correctly called a lie. Rather than fork the drive, the coverage
 * spec registers here and is called at every state the gate scans — so the two
 * specs cannot drift apart about what this page shows.
 */
const scanObservers: Array<(page: Page, label: string) => Promise<void>> = [];

export function addScanObserver(fn: (page: Page, label: string) => Promise<void>): void {
  scanObservers.push(fn);
}

/**
 * Drive-only mode: walk every state and run the observers, but skip the
 * oracles.
 *
 * `verdict-coverage.spec.ts` needs the same STATES the gate visits and none of
 * its measurements — it is asking which markers the page renders, not whether
 * they contrast. Running axe, both contrast walks and the non-text oracle a
 * second time doubled the gate's work for no answer, and the browser was shut
 * from under it before the drive finished.
 *
 * THE DANGER IN A SWITCH LIKE THIS is obvious: flip it on by accident and the
 * accessibility gate goes green having measured nothing, which is precisely
 * the failure mode §4.1 catalogues. So it is not trusted. `scan` counts the
 * states where it really ran the oracles, and `a11y.spec.ts` asserts that
 * count at the end of every run — a degraded gate then fails naming the
 * number, instead of passing.
 */
let driveOnly = false;
let fullScans = 0;

export function setDriveOnly(): void {
  driveOnly = true;
}

export function fullScanCount(): number {
  return fullScans;
}

export async function scan(page: Page, label: string): Promise<void> {
  await settle(page);
  for (const observe of scanObservers) await observe(page, label);
  if (driveOnly) return;
  fullScans++;
  await expectNotBlank(page, label);
  // TWO axe runs, deliberately, and this is not a style choice.
  //
  // `AxeBuilder.withTags()` and `AxeBuilder.withRules()` both write the same
  // `options.runOnly` field, so the second call SILENTLY REPLACES the first —
  // the axe-core/playwright source says so in as many words on `withRules`
  // ("Cannot be used with AxeBuilder#withTags"). Chained as
  // `.withTags(TAGS).withRules([...4 landmark rules])`, axe runs those FOUR
  // best-practice rules and NOT ONE WCAG RULE, while a green result reads
  // exactly like a full A/AA pass. For scale, `withTags(TAGS)` selects 69 of
  // axe-core 4.12's 105 rule definitions; the chained form executes 4.
  //
  // The landmark four are still wanted because they are best-practice rather
  // than WCAG-tagged, so `withTags` alone does not reach them — and this page
  // has the shape they catch: a sticky `<header role="banner">` above a
  // `<div id="app">` holding an `<aside class="cl-hero-why">`, three `<nav>`s
  // (the shared actions, the exhibit strip's wrapper and Related demos), one
  // `<main>` and a footer.
  const wcag = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  const landmarks = await new AxeBuilder({ page })
    .withRules([
      'landmark-no-duplicate-banner',
      'landmark-unique',
      'landmark-one-main',
      'landmark-complementary-is-top-level',
    ])
    .analyze();
  const results = {
    violations: [...wcag.violations, ...landmarks.violations],
    incomplete: [...wcag.incomplete, ...landmarks.incomplete],
  };

  const violations = results.violations.map((v) => ({
    state: label,
    id: v.id,
    impact: v.impact,
    help: v.help,
    nodes: v.nodes.map((n) => n.target.join(' ')).slice(0, 8),
  }));
  softExpect(violations, `axe violations in state: ${label}`, []);

  // The `incomplete` bucket is asserted, not skimmed. `aria-prohibited-attr`
  // and `aria-required-children` appear ONLY here — never in `violations` — so
  // a gate that ignores this bucket cannot see either. Only `color-contrast`
  // is allowed to remain, and only because the arithmetic walk below judges
  // those ratios for real; no other rule is filtered out.
  const unexplainedIncomplete = results.incomplete
    .filter((v) => v.id !== 'color-contrast')
    .map((v) => ({
      state: label,
      id: v.id,
      nodes: v.nodes.map((n) => n.target.join(' ')).slice(0, 8),
    }));
  softExpect(unexplainedIncomplete, `axe incomplete results in state: ${label}`, []);

  const contrast = Array.from(new Set(formatContrastFailures(await auditContrast(page))));
  softExpect(contrast, `measured contrast failures in state: ${label}`, []);

  // axe's `label` rule accepts a bare `placeholder` as an accessible name, so a
  // deleted label can leave this gate green. See `control-names.ts`.
  const unnamed = formatControlNameFailures(await auditControlNames(page));
  softExpect(unnamed, `form controls named only by placeholder/title in state: ${label}`, []);

  // The aria-hidden walk, exemption lifted — axe skips this text entirely and
  // the default walk honours the same boundary, so this second call is the
  // ONLY thing that ever measures it. See `contrast.ts` for the inventory.
  const hiddenContrast = Array.from(
    new Set(
      formatContrastFailures(
        await auditContrast(page, '[aria-hidden="true"], [aria-hidden="true"] *', true)
      )
    )
  );
  softExpect(hiddenContrast, `measured aria-hidden contrast failures in state: ${label}`, []);

  await soft(() => expectNoNewNonTextFailures(page, label));
  await soft(() => expectScrollersReachable(page, label));
  await soft(() => expectNoInvisibleFocusTargets(page, label));
  await soft(() => expectNoHorizontalOverflow(page, label));
}

// ── The drive ───────────────────────────────────────────────────────────────

/** Switch to a tab by clicking it, and prove the switch happened. */
async function openTab(page: Page, name: RegExp, panelId: string): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator(panelId)).toBeVisible();
  // Not merely visible: NOT EMPTY. These panels render lazily and
  // asynchronously, so a renderer that threw leaves the panel on screen and
  // blank — and a blank region is what a scan calls perfectly accessible.
  await expect(page.locator(panelId)).not.toBeEmpty();
}

/** Open every `<details>` in a panel through its own summary, and scan. */
async function openDisclosures(
  page: Page,
  panelId: string,
  scanAt: (state: string) => Promise<void>,
  label: string,
): Promise<void> {
  const summaries = page.locator(`${panelId} details:not([open]) > summary`);
  const count = await summaries.count();
  for (let i = 0; i < count; i++) {
    // Re-query each time: opening one disclosure changes the match set.
    const next = page.locator(`${panelId} details:not([open]) > summary`).first();
    if ((await next.count()) === 0) break;
    await next.click();
  }
  await expect(page.locator(`${panelId} details:not([open])`)).toHaveCount(0);
  await scanAt(`${label}: every disclosure opened through its summary`);
}

/**
 * Drive the lab through the states that render content, scanning each.
 *
 * Five things shape this drive:
 *
 *  - THE ARRIVAL STATE IS SCANNED FIRST, exactly as a reader gets it: exhibit
 *    1 active and already derived, five panels hidden AND UNRENDERED, every
 *    disclosure shut.
 *
 *  - EVERY PANEL IS RENDERED LAZILY, so a tab that is never clicked is a panel
 *    that is not in the DOM at all. Each of the six is activated through its
 *    real tab button and scanned in its own driven states.
 *
 *  - EVERY REFUSAL AND FAILURE STATE. A malformed connection ID paints
 *    `aria-invalid` and replaces the key ladder with a refusal; every one of
 *    exhibit 6's seven breaks renders a different verdict tone, two of them
 *    refused before any decryption; exhibit 4's flipped bit replaces the alarm
 *    verdict with "not opened"; and three controls retire their evidence on
 *    input. None of those is reachable without doing something wrong on
 *    purpose, and a gate that scans only the happy path has never seen the
 *    colours this lab uses to say "no".
 *
 *  - THE STEPPER IS SCANNED AT EVERY ONE OF ITS SIX STATES. It is the page's
 *    one animation and its one progressive reveal, so the intermediate
 *    renderings — where some stages are done and others are not, and where the
 *    hex views have grown a sample window that was not there a moment ago —
 *    are exactly the ones a single end-state scan would miss.
 *
 *  - HOVER IS A STATE, AND IT PERSISTS AFTER A CLICK. `:hover` stays on the
 *    element under the pointer after `page.click()` resolves, so it is the
 *    state a reader occupies the instant after pressing a button — and
 *    `.exhibit-strip-item:hover`, `.btn:hover` and `.btn-primary:hover` all repaint their
 *    fill or border. Each is scanned explicitly.
 *
 *  - NO FIXED TIMEOUTS. Every wait is on a real DOM completion signal: a
 *    verdict marker appearing, a stage count, `aria-selected`, `aria-invalid`.
 */
export async function driveAllStates(page: Page, theme: string): Promise<void> {
  const scanAt = (s: string): Promise<void> => scan(page, `${theme} / ${s}`);

  await scanAt('arrival: exhibit 1 derived, five panels unrendered, disclosures shut');

  // ── The shared skip link, focused ───────────────────────────────────────
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur?.());
  await page.keyboard.press('Tab');
  await expect(page.locator('a.cl-skip-link')).toBeFocused();
  await scanAt('the shared skip link focused, slid in from top:-3rem');

  // ── Exhibit 1: refusals, a foreign connection ID, retired evidence ──────
  const cid = page.locator('#cid-input');
  const original = (await cid.inputValue()) ?? '';

  // The field is marked invalid when the reader ASKS for a derivation, not on
  // every keystroke: `aria-invalid` on a half-typed value would announce a
  // field as wrong while it is still being filled in correctly.
  await cid.fill('not hex at all');
  await expect(cid).toHaveAttribute('aria-invalid', 'false');
  await page.locator('#derive-btn').click();
  await expect(cid).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('[data-verdict="keys-derivation"][data-tone="refused"]')).toBeVisible();
  await scanAt('exhibit 1: a non-hex connection ID refused behind aria-invalid');

  await cid.fill('0badc0ff');
  await page.locator('#derive-btn').click();
  await expect(page.locator('[data-verdict="keys-derivation"][data-tone="refused"]')).toBeVisible();
  await scanAt('exhibit 1: a 4-byte connection ID refused as too short');

  await cid.fill('0badc0ffee1dea00');
  await expect(page.locator('[data-verdict="keys-derivation"][data-tone="retired"]')).toBeVisible();
  await scanAt('exhibit 1: evidence retired because the connection ID changed');

  await page.locator('#derive-btn').click();
  await expect(page.locator('[data-verdict="keys-derivation"][data-tone="alarm"]')).toBeVisible();
  await scanAt('exhibit 1: keys derived from a connection ID of the reader’s own');

  await openDisclosures(page, '#panel-keys', scanAt, 'exhibit 1');

  await page.locator('#reset-cid-btn').click();
  await expect(page.locator('[data-verdict="keys-derivation"][data-tone="pass"]')).toBeVisible();
  await expect(cid).toHaveValue(original);
  await scanAt('exhibit 1: back on the RFC’s connection ID, hovering the reset button');

  // ── Exhibit 2 ───────────────────────────────────────────────────────────
  await openTab(page, /Seal The Payload/, '#panel-seal');
  await expect(page.locator('[data-verdict="seal-result"]')).toBeVisible();
  await scanAt('exhibit 2: the sealed payload, nonce XOR and tag');
  await openDisclosures(page, '#panel-seal', scanAt, 'exhibit 2');

  // ── Exhibit 3: every stepper state ──────────────────────────────────────
  await openTab(page, /Hide The Packet Number/, '#panel-hide');
  await expect(page.locator('#hp-count')).toHaveText('step 0 of 5');
  await expect(page.locator('#hp-reset')).toBeDisabled();
  await scanAt('exhibit 3: the stepper at step 0, nothing run');

  for (let step = 1; step <= 5; step++) {
    await page.locator('#hp-next').click();
    await expect(page.locator('#hp-count')).toHaveText(`step ${step} of 5`);
    await expect(page.locator(`.stepper-stage[data-stage="${step}"]`)).toHaveAttribute(
      'data-current',
      'true',
    );
    await scanAt(`exhibit 3: the stepper after step ${step}, the reveal just fired`);
  }
  await expect(page.locator('#hp-next')).toBeDisabled();
  await expect(page.locator('[data-verdict="hide-result"]')).toBeVisible();
  await expect(page.locator('[data-verdict="open-result"]')).toBeVisible();

  await page.locator('#hp-reset').click();
  await expect(page.locator('#hp-count')).toHaveText('step 0 of 5');
  await scanAt('exhibit 3: the stepper reset, with the reset button hovered and disabled');

  await page.locator('#hp-all').click();
  await expect(page.locator('#hp-count')).toHaveText('step 5 of 5');
  await scanAt('exhibit 3: all five run at once');
  await openDisclosures(page, '#panel-hide', scanAt, 'exhibit 3');

  // ── Exhibit 4: the negative-claim fixture, and its bite ─────────────────
  await openTab(page, /The Observer/, '#panel-observer');
  await expect(page.locator('[data-verdict="observer-result"][data-tone="alarm"]')).toBeVisible();
  await expect(page.locator('[data-verdict="observer-negative-claim"]')).toBeVisible();
  await scanAt('exhibit 4: the alarm verdict and the negative claim');
  await openDisclosures(page, '#panel-observer', scanAt, 'exhibit 4');

  await page.locator('#observe-flip-btn').click();
  await expect(page.locator('[data-verdict="observer-result"][data-tone="retired"]')).toBeVisible();
  await scanAt('exhibit 4: evidence retired after one payload bit was flipped');

  await page.locator('#observe-btn').click();
  await expect(page.locator('[data-verdict="observer-result"][data-tone="refused"]')).toBeVisible();
  await scanAt('exhibit 4: not opened, and no server name shown');

  await page.locator('#observe-restore-btn').click();
  await page.locator('#observe-btn').click();
  await expect(page.locator('[data-verdict="observer-result"][data-tone="alarm"]')).toBeVisible();
  await scanAt('exhibit 4: restored to the RFC’s packet, button hovered');

  // ── Exhibit 5 ───────────────────────────────────────────────────────────
  await openTab(page, /Other Direction, Other Cipher/, '#panel-others');
  for (const marker of ['a3-result', 'a4-result', 'a4-wrong-odcid', 'a5-result']) {
    await expect(page.locator(`[data-verdict="${marker}"]`)).toBeVisible();
  }
  await scanAt('exhibit 5: the server Initial, the Retry tag and the ChaCha20 packet');
  await openDisclosures(page, '#panel-others', scanAt, 'exhibit 5');

  // ── Exhibit 6: every one of the seven breaks ────────────────────────────
  await openTab(page, /Break It On Purpose/, '#panel-break');
  await expect(page.locator('[data-verdict="break-result"][data-tone="pass"]')).toBeVisible();
  await scanAt('exhibit 6: the intact baseline packet, opened');

  const options = await page.locator('#break-select option').evaluateAll((nodes) =>
    nodes.map((n) => (n as HTMLOptionElement).value),
  );
  expect(options.length, 'exhibit 6 must offer every break').toBe(7);

  for (const value of options.slice(1)) {
    await page.locator('#break-select').selectOption(value);
    await expect(page.locator('[data-verdict="break-result"][data-tone="retired"]')).toBeVisible();
    await page.locator('#break-run').click();
    await expect(page.locator('[data-verdict="break-result"][data-tone="retired"]')).toHaveCount(0);
    await scanAt(`exhibit 6: the "${value}" break, run`);
  }

  // The no-op guard, as a STATE rather than only as a claim: re-selecting the
  // same option must not retire a fresh verdict.
  const current = await page.locator('#break-select').inputValue();
  await page.locator('#break-select').selectOption(current);
  await expect(page.locator('[data-verdict="break-result"][data-tone="retired"]')).toHaveCount(0);
  await scanAt('exhibit 6: re-selecting the same break left its verdict standing');

  await openDisclosures(page, '#panel-break', scanAt, 'exhibit 6');

  // ── Hover and focus states ──────────────────────────────────────────────
  await page.locator('#break-run').hover();
  await scanAt('a primary button hovered');
  await page.getByRole('tab', { name: /Keys From Nothing Secret/ }).hover();
  await scanAt('an unselected tab hovered');
  await page.locator('#break-select').focus();
  await scanAt('the break selector focused, showing its focus ring');

  // ── Back to the first panel, with all six now rendered ──────────────────
  await openTab(page, /Keys From Nothing Secret/, '#panel-keys');
  await scanAt('back on exhibit 1 with all six panels rendered');
}
