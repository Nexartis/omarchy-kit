// SPDX-License-Identifier: MIT
// INV-BB-01 (Wallet Air-Gap) & INV-BB-10 (Gmail Protocol Boundary).

export const PINNED_EXTENSION_ID = 'fgblnidcdilohfdmofbnngghhlpgdmil';

export const FORBIDDEN_WALLET_IDS = Object.freeze([
  'hnfanknocfeofbddgcijnmhnfnkdnaad', // Coinbase Wallet
  'kmhcihpebfmpgmihbkipmjlmmioameka', // Eternl
  'nkbihfbeogaeaoehlefnkodbefgpgknn', // MetaMask
  'bfnaelmomeimhlpmgjnjophhpkkoljpa', // Phantom
  'ojbcfhjmpigfobfclfflafhblgemeidi', // Lace
]);

const FORBIDDEN_WALLET_SET = new Set(FORBIDDEN_WALLET_IDS);

export function isBlockedGmailHost(host) {
  const h = String(host || '').trim().toLowerCase();
  return (
    h === 'mail.google.com' ||
    h.endsWith('.mail.google.com') ||
    h === 'gmail.com' ||
    h.endsWith('.gmail.com')
  );
}

export function isMailBlockedUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || '').trim());
    return isBlockedGmailHost(u.hostname);
  } catch {
    return false;
  }
}

export function isAllowedHttpOrigin(rawUrl) {
  try {
    const u = new URL(String(rawUrl || '').trim());
    const scheme = u.protocol.toLowerCase();
    const host = u.hostname.toLowerCase();
    if (isBlockedGmailHost(host)) return false;
    if (scheme === 'https:') return true;
    if (scheme === 'http:') {
      if (host !== '127.0.0.1' && host !== 'localhost') return false;
      if (u.port === '9222') return false;
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function verifyExtensionAirGap(installedExtensions = []) {
  const walletMatches = [];
  const installedIds = [];
  for (const ext of installedExtensions) {
    const id = String(ext?.id || '').trim().toLowerCase();
    if (!id) continue;
    installedIds.push(id);
    if (FORBIDDEN_WALLET_SET.has(id)) {
      walletMatches.push(id);
    }
  }
  return {
    ok: walletMatches.length === 0,
    walletExtensions: walletMatches,
    installedExtensionIds: installedIds,
  };
}
