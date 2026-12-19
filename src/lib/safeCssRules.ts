/**
 * Safe cross-origin CSSStyleSheet.cssRules access.
 *
 * Some screenshot utilities iterate document.styleSheets and read
 * stylesheet.cssRules on every sheet. Cross-origin stylesheets (e.g.
 * Google Fonts at https://fonts.googleapis.com/css2) throw a
 * SecurityError when cssRules is accessed due to the same-origin
 * policy. Without a guard, one inaccessible stylesheet can abort the
 * entire stylesheet walk and surface an uncaught error in the console.
 *
 * This module wraps CSSStyleSheet.prototype.cssRules so that
 * SecurityError (and other inaccessible-stylesheet exceptions) are
 * caught, logged once, and replaced with an empty CSSRuleList. All
 * other stylesheets continue to be processed normally. No CORS headers
 * are changed and no browser security restriction is weakened.
 */

let hasLogged = false;

function logOnce(message: string): void {
  if (!hasLogged) {
    hasLogged = true;
    console.log(`[safe-css-rules] ${message}`);
  }
}

function getEmptyCssRules(): CSSRuleList {
  const style = document.createElement('style');
  document.head.appendChild(style);
  const rules = style.sheet?.cssRules;
  document.head.removeChild(style);
  return (rules ?? []) as CSSRuleList;
}

export function installSafeCssRules(): void {
  const originalDescriptor = Object.getOwnPropertyDescriptor(
    CSSStyleSheet.prototype,
    'cssRules'
  );

  if (!originalDescriptor || !originalDescriptor.get) {
    return;
  }

  const originalGet = originalDescriptor.get;

  Object.defineProperty(CSSStyleSheet.prototype, 'cssRules', {
    get(this: CSSStyleSheet): CSSRuleList {
      try {
        return originalGet.call(this);
      } catch (err) {
        if (err instanceof DOMException && err.name === 'SecurityError') {
          logOnce(
            `Skipping cross-origin stylesheet (${
              this.href ?? 'inline'
            }): cssRules access blocked by same-origin policy. ` +
              'This is expected for external stylesheets such as Google Fonts. ' +
              'Screenshot capture continues with remaining stylesheets.'
          );
          return getEmptyCssRules();
        }
        throw err;
      }
    },
    configurable: true,
  });
}
