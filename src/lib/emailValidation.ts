/**
 * Signup email & disposable domain validation helpers.
 */

export const DISPOSABLE_EMAIL_DOMAINS: ReadonlySet<string> = new Set([
  '0-mail.com',
  '10minemail.com',
  '10minutemail.com',
  '10minutemail.net',
  '10minutemail.org',
  '1secmail.com',
  '1secmail.net',
  '1secmail.org',
  '20minutemail.com',
  '33mail.com',
  'anonbox.net',
  'anonymbox.com',
  'binkmail.com',
  'bobmail.info',
  'burnermail.io',
  'chammy.info',
  'cool.fr.nf',
  'courriel.fr.nf',
  'crazymailing.com',
  'dcctb.com',
  'devnullmail.com',
  'discard.email',
  'discardmail.com',
  'dispostable.com',
  'dodgeit.com',
  'dodgit.com',
  'dropmail.me',
  'e4ward.com',
  'emailfake.com',
  'emailondeck.com',
  'esiix.com',
  'ezztt.com',
  'fakeinbox.com',
  'fakemail.net',
  'filzmail.com',
  'generator.email',
  'getairmail.com',
  'getnada.com',
  'grr.la',
  'guerrillamail.biz',
  'guerrillamail.com',
  'guerrillamail.de',
  'guerrillamail.info',
  'guerrillamail.net',
  'guerrillamail.org',
  'guerrillamailblock.com',
  'haltospam.com',
  'harakirimail.com',
  'icznn.com',
  'ieatspam.eu',
  'ieatspam.info',
  'inboxbear.com',
  'inboxkitten.com',
  'incognitomail.org',
  'jetable.com',
  'jetable.fr.nf',
  'jetable.net',
  'jetable.org',
  'kasmail.com',
  'klzlk.com',
  'kurzepost.de',
  'laafd.com',
  'lifebyfood.com',
  'lookugly.com',
  'mail-temporaire.fr',
  'mailcatch.com',
  'maildrop.cc',
  'mailinator.com',
  'mailinator.net',
  'mailinator.org',
  'mailnesia.com',
  'mega.zik.dj',
  'meltmail.com',
  'mierdamail.com',
  'mintemail.com',
  'moakt.com',
  'mohmal.com',
  'moncourrier.fr.nf',
  'monemail.fr.nf',
  'monmail.fr.nf',
  'mt2009.com',
  'mt2014.com',
  'mytemp.email',
  'mytrashmail.com',
  'nada.email',
  'nada.ltd',
  'no-spam.ws',
  'nomail.xl.cx',
  'nospam.ze.tc',
  'nospam4.us',
  'nospamfor.us',
  'nospamthanks.info',
  'notmailinator.com',
  'nowmymail.com',
  'objectmail.com',
  'obobbo.com',
  'oneoffemail.com',
  'ordinaryamerican.net',
  'owlpic.com',
  'pokemail.net',
  'pookmail.com',
  'proxymail.eu',
  'rcpt.at',
  'reallymymail.com',
  'recode.me',
  'recursor.net',
  'regbypass.com',
  'rtrtr.com',
  'safe-mail.net',
  'saynotospams.com',
  'selfdestructingmail.com',
  'sendspamhere.com',
  'sharklasers.com',
  'shiftmail.com',
  'shitmail.me',
  'shortmail.net',
  'skeefmail.com',
  'slopsbox.com',
  'smellfear.com',
  'snakemail.com',
  'sneakemail.com',
  'sofort-mail.de',
  'soodonims.com',
  'spam4.me',
  'spamavert.com',
  'spambog.com',
  'spambox.us',
  'spamcannon.com',
  'spamcannon.net',
  'spamcon.org',
  'spamcorptastic.com',
  'spamcowboy.com',
  'spamcowboy.net',
  'spamcowboy.org',
  'spamday.com',
  'spamex.com',
  'spamfree24.de',
  'spamfree24.info',
  'spamfree24.net',
  'spamfree24.org',
  'spamgoes.in',
  'spamgourmet.com',
  'spamherelots.com',
  'spamhereplease.com',
  'spamhole.com',
  'spaml.com',
  'spaml.de',
  'spammotel.com',
  'spamobox.com',
  'spamoff.de',
  'spamslicer.com',
  'spamspot.com',
  'spamthis.co.uk',
  'spamthisplease.com',
  'speed.1s.fr',
  'supergreatmail.com',
  'supermailer.jp',
  'suremail.info',
  'teewars.org',
  'teleworm.com',
  'teleworm.us',
  'temp-mail.io',
  'temp-mail.org',
  'tempail.com',
  'tempalias.com',
  'tempe-mail.com',
  'tempemail.biz',
  'tempemail.com',
  'tempemail.net',
  'tempinbox.co.uk',
  'tempinbox.com',
  'tempmail.com',
  'tempmail.eu',
  'tempmail.net',
  'tempmail2.com',
  'tempmaildemo.com',
  'tempmailer.com',
  'tempmailo.com',
  'tempomail.fr',
  'temporaryemail.net',
  'temporaryforwarding.com',
  'temporaryinbox.com',
  'tempr.email',
  'thankyou2010.com',
  'thisisnotmyrealemail.com',
  'throam.com',
  'throwaway.email',
  'throwawaymail.com',
  'tittbit.in',
  'tmail.ws',
  'tmpmail.net',
  'tmpmail.org',
  'tradermail.info',
  'trash-amil.com',
  'trash-mail.com',
  'trash2009.com',
  'trashemail.de',
  'trashmail.com',
  'trashmail.me',
  'trashmail.net',
  'trashmail.org',
  'trashmailer.com',
  'trashymail.com',
  'txcct.com',
  'tyldd.com',
  'uggsrock.com',
  'upliftnow.com',
  'uplipht.com',
  'venompen.com',
  'veryrealemail.com',
  'viditag.com',
  'viewcastmedia.com',
  'viewcastmedia.net',
  'viewcastmedia.org',
  'webm4il.info',
  'wegwerfemail.de',
  'wegwerfmail.de',
  'wegwerfmail.net',
  'wegwerfmail.org',
  'wh4f.org',
  'whyspam.me',
  'willselfdestruct.com',
  'winemaven.info',
  'wronghead.com',
  'wuzup.net',
  'wuzupmail.net',
  'wwjmp.com',
  'xagloo.com',
  'xemaps.com',
  'xents.com',
  'xmaily.com',
  'xojxe.com',
  'xoxy.net',
  'yep.it',
  'yogamaven.com',
  'yoggm.com',
  'yomail.info',
  'yopmail.com',
  'yopmail.fr',
  'yopmail.net',
  'yuurok.com',
  'zehnminutenmail.de',
  'zippymail.info',
  'zoaxe.com',
  'zoemail.org',
]);

const RESERVED_INVALID_TLDS = new Set(['local', 'localhost', 'invalid', 'internal', 'arpa']);

export interface EmailValidationResult {
  valid: boolean;
  domain: string;
  error: string | null;
}

/**
 * Checks whether a domain or any of its parent domains is a known disposable email provider.
 */
export function isDisposableEmailDomain(domain: string): boolean {
  const normalized = domain.trim().toLowerCase().replace(/\.+$/, '');
  if (!normalized) return false;
  const labels = normalized.split('.');
  for (let i = 0; i <= labels.length - 2; i++) {
    const candidate = labels.slice(i).join('.');
    if (DISPOSABLE_EMAIL_DOMAINS.has(candidate)) {
      return true;
    }
  }
  return false;
}

/**
 * Validates email format, domain hostname syntax, and blocks disposable/temporary email domains.
 */
export function validateSignupEmail(rawEmail: string): EmailValidationResult {
  const email = rawEmail.trim().toLowerCase();
  if (!email) {
    return { valid: false, domain: '', error: 'Enter your email address.' };
  }
  const parts = email.split('@');
  if (parts.length !== 2 || !parts[0] || !parts[1] || /\s/.test(email)) {
    return { valid: false, domain: '', error: 'Enter a valid email address.' };
  }

  const [localPart, domain] = parts;
  if (localPart.startsWith('.') || localPart.endsWith('.') || localPart.includes('..')) {
    return { valid: false, domain, error: 'Enter a valid email address.' };
  }

  const labels = domain.split('.');
  const validLabels =
    labels.length >= 2 &&
    labels.every((label) => label.length >= 1 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label));
  const tld = labels[labels.length - 1] ?? '';
  const validTld = /^(?:[a-z]{2,}|xn--[a-z0-9-]+)$/.test(tld) && !RESERVED_INVALID_TLDS.has(tld);

  if (!validLabels || !validTld || domain.length > 253) {
    return { valid: false, domain, error: 'Enter an email address with a valid domain.' };
  }

  if (isDisposableEmailDomain(domain)) {
    return {
      valid: false,
      domain,
      error: `Disposable or temporary email domains (${domain}) are not allowed. Please use a permanent email address.`,
    };
  }

  return { valid: true, domain, error: null };
}
