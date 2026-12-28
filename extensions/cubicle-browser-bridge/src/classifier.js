// SPDX-License-Identifier: MIT
// Pre-execution action risk classifier & auth-wall handoff detector.
// Mirrors OmarchyKit::AgentMesh::BrowserActionClassifier 1:1 (verified against spec/vectors/browser_scope_v1.json).

import { isBlockedGmailHost } from './airgap.js';

const X_HOSTS = new Set(['x.com', 'www.x.com', 'twitter.com', 'www.twitter.com', 'mobile.x.com']);
const LINKEDIN_HOSTS = new Set(['linkedin.com', 'www.linkedin.com']);
const X_PUBLISH_TESTIDS = new Set(['tweetbutton', 'tweetbuttoninline']);
const X_CONFIRM_TESTIDS = new Set(['confirmationsheetconfirm', 'retweetconfirm', 'unfollowconfirm']);
const X_DM_TESTIDS = new Set(['dmcomposersendbutton', 'sendbutton']);

function parseUrlSafe(raw) {
  try {
    return new URL(String(raw || '').trim());
  } catch {
    return null;
  }
}

function combinedLabel(target) {
  const parts = [];
  const name = String(target?.name || '').trim();
  const aria = String(target?.aria_label ?? target?.ariaLabel ?? '').trim();
  if (name) parts.push(name);
  if (aria) parts.push(aria);
  return parts.join(' ');
}

function isTargetEmpty(t) {
  return (
    !String(t?.role || '').trim() &&
    !String(t?.name || '').trim() &&
    !String(t?.aria_label ?? t?.ariaLabel ?? '').trim() &&
    !String(t?.test_id ?? t?.testId ?? '').trim() &&
    !String(t?.tag_name ?? t?.tagName ?? '').trim()
  );
}

function isConfirmKey(rawKey) {
  const k = String(rawKey || '').trim().toLowerCase();
  return k === 'enter' || k === 'return' || k === 'numpadenter' || k === 'space' || k === ' ';
}

export function classifyAction(originOrUrl, actionKind, target = {}) {
  const parsed = parseUrlSafe(originOrUrl);
  const scheme = parsed ? parsed.protocol.replace(/:$/, '').toLowerCase() : '';
  const host = parsed ? parsed.hostname.toLowerCase() : '';

  if (['file', 'chrome', 'chrome-extension', 'javascript', 'data'].includes(scheme)) {
    return { decision: 'hard_block', category: 'forbidden_scheme', reason: 'scheme_not_allowed' };
  }
  if (isBlockedGmailHost(host)) {
    return { decision: 'hard_block', category: 'gmail_protocol_boundary', reason: 'gmail_must_use_auris_mail_oauth2' };
  }

  const act = String(actionKind || '').trim().toLowerCase();
  if (['read', 'navigate', 'snapshot', 'scroll', 'wait', 'screenshot'].includes(act)) {
    return { decision: 'allow_within_scope', category: act, reason: 'non_mutating_observation' };
  }
  if (act === 'upload' || act === 'upload_media') {
    return { decision: 'allow_within_scope', category: 'upload_media', reason: 'media_staging_upload' };
  }
  if (act === 'fill') {
    const inputType = String(target?.input_type ?? target?.inputType ?? '').trim().toLowerCase();
    if (inputType === 'password') {
      return { decision: 'require_exception_gate', category: 'account_settings', reason: 'password_input_requires_human_handoff' };
    }
    return { decision: 'allow_within_scope', category: 'stage_draft', reason: 'composer_fill' };
  }

  const interactiveTrigger = act === 'click' || act === 'submit' || (act === 'press' && isConfirmKey(target?.key));
  if (act === 'press' && !interactiveTrigger) {
    return { decision: 'allow_within_scope', category: 'press', reason: 'non_submit_keypress' };
  }
  if (!interactiveTrigger) {
    return { decision: 'require_exception_gate', category: 'unknown_action', reason: 'unrecognized_action_fail_closed' };
  }
  if (act === 'press' && isConfirmKey(target?.key)) {
    return { decision: 'require_exception_gate', category: 'publish', reason: 'confirm_key_press_requires_exception_gate' };
  }
  if (isTargetEmpty(target)) {
    return { decision: 'require_exception_gate', category: 'unclassified_target', reason: 'unclassified_target_fail_closed' };
  }

  const label = combinedLabel(target);
  const testIdLower = String(target?.test_id ?? target?.testId ?? '').trim().toLowerCase();
  const roleLower = String(target?.role || '').trim().toLowerCase();
  const tagLower = String(target?.tag_name ?? target?.tagName ?? '').trim().toLowerCase();
  const formActionLower = String(target?.form_action ?? target?.formAction ?? '').trim().toLowerCase();
  const hrefLower = String(target?.href || '').trim().toLowerCase();

  // 1. Universal OAuth / Payment / Account gates.
  if (/\b(authorize(?:\s+app)?|allow\s+access|grant\s+permission|consent|approve\s+access)\b/i.test(label) || hrefLower.includes('/oauth/authorize')) {
    return { decision: 'require_exception_gate', category: 'oauth_consent', reason: 'universal_oauth_consent_gate' };
  }
  if (
    /\b(pay(?:\s+now)?|checkout|purchase|place\s+order|subscribe|confirm\s+transfer|buy\s+now|send\s+money)\b/i.test(label) ||
    formActionLower.includes('checkout') ||
    formActionLower.includes('payment')
  ) {
    return { decision: 'require_exception_gate', category: 'payment', reason: 'universal_payment_gate' };
  }
  if (/\b(delete\s+account|deactivate(?:\s+account)?|change\s+password|two[- ]factor|2fa|revoke\s+key|security\s+settings)\b/i.test(label)) {
    return { decision: 'require_exception_gate', category: 'account_settings', reason: 'universal_account_settings_gate' };
  }

  // 2. X / Twitter gates.
  if (X_HOSTS.has(host)) {
    if (X_PUBLISH_TESTIDS.has(testIdLower)) {
      return {
        decision: 'require_exception_gate',
        category: /post\s+all/i.test(label) ? 'post_all' : 'publish',
        reason: 'x_publish_testid_gate',
      };
    }
    if (X_DM_TESTIDS.has(testIdLower)) {
      return { decision: 'require_exception_gate', category: 'dm_send', reason: 'x_dm_send_testid_gate' };
    }
    if (X_CONFIRM_TESTIDS.has(testIdLower)) {
      return { decision: 'require_exception_gate', category: 'delete', reason: 'x_confirm_destructive_gate' };
    }
    if (!/\b(add\s+another\s+post|add\s+photos|add\s+media|save\s+draft|what's\s+happening|compose|add\s+a\s+title|start\s+writing|new\s+article|apply)\b/i.test(label)) {
      if (/\bpost\s+all\b/i.test(label)) {
        return { decision: 'require_exception_gate', category: 'post_all', reason: 'x_post_all_label_gate' };
      }
      if (/\breply\b/i.test(label) && (roleLower === 'button' || tagLower === 'button')) {
        return { decision: 'require_exception_gate', category: 'reply_send', reason: 'x_reply_label_gate' };
      }
      if (/\b(delete|remove|unfollow|block)\b/i.test(label)) {
        return { decision: 'require_exception_gate', category: 'delete', reason: 'x_delete_label_gate' };
      }
      if (/\b(post|publish|repost|retweet|send)\b/i.test(label)) {
        return { decision: 'require_exception_gate', category: 'publish', reason: 'x_publish_label_gate' };
      }
    }
  }

  // 3. LinkedIn gates.
  if (LINKEDIN_HOSTS.has(host)) {
    if (testIdLower.includes('share-actions__primary-action') || testIdLower.includes('msg-form__send-button')) {
      return { decision: 'require_exception_gate', category: 'publish', reason: 'linkedin_primary_submit_gate' };
    }
    if (!/\b(start\s+a\s+post|save\s+(?:as\s+)?draft|add\s+media|add\s+a\s+photo|edit\s+draft|discard)\b/i.test(label)) {
      if (/\b(send|reply)\b/i.test(label)) {
        return { decision: 'require_exception_gate', category: 'dm_send', reason: 'linkedin_send_gate' };
      }
      if (/\b(delete|withdraw|remove)\b/i.test(label)) {
        return { decision: 'require_exception_gate', category: 'delete', reason: 'linkedin_delete_gate' };
      }
      if (/\b(post|publish|repost|connect|follow)\b/i.test(label)) {
        return { decision: 'require_exception_gate', category: 'publish', reason: 'linkedin_publish_gate' };
      }
    }
  }

  // 4. Generic destructive button & form submit.
  if (/^\s*(delete|destroy|permanently\s+remove|drop\s+database)\s*$/i.test(label) && (roleLower === 'button' || tagLower === 'button')) {
    return { decision: 'require_exception_gate', category: 'delete', reason: 'generic_destructive_button_gate' };
  }
  if (act === 'submit') {
    return { decision: 'require_exception_gate', category: 'publish', reason: 'form_submit_requires_exception_gate' };
  }

  return { decision: 'allow_within_scope', category: 'stage_draft', reason: 'benign_in_scope_interaction' };
}

export function detectHandoffWall(url, signals = {}) {
  if (signals?.has_turnstile_widget) return { requires_handoff: true, reason: 'cloudflare_turnstile_challenge' };
  if (signals?.has_captcha_widget) return { requires_handoff: true, reason: 'captcha_challenge' };
  if (signals?.has_passkey_prompt) return { requires_handoff: true, reason: 'webauthn_passkey_challenge' };
  if (signals?.has_otp_input) return { requires_handoff: true, reason: 'two_factor_auth_required' };

  const u = parseUrlSafe(url);
  const host = u ? u.hostname.toLowerCase() : '';
  const path = u ? u.pathname.toLowerCase() : '';

  if (
    host === 'accounts.google.com' ||
    host === 'login.microsoftonline.com' ||
    path.includes('/i/flow/login') ||
    path.startsWith('/login') ||
    path.startsWith('/uas/login') ||
    path.startsWith('/checkpoint/challenge') ||
    path.includes('/two-factor') ||
    path.includes('/mfa')
  ) {
    return { requires_handoff: true, reason: 'login_or_sso_wall' };
  }

  if (signals?.has_password_input) return { requires_handoff: true, reason: 'password_signin_form' };

  const markers = Array.isArray(signals?.detected_markers) ? signals.detected_markers : [];
  for (const rawM of markers) {
    const m = String(rawM || '').trim().toLowerCase();
    if (m.includes('turnstile') || m.includes('captcha') || m.includes('challenge') || m.includes('verify_human')) {
      return { requires_handoff: true, reason: `anti_bot_challenge:${m}` };
    }
  }

  const title = String(signals?.title || '');
  if (/\b(just a moment|verify you are human|security verification|two-step verification)\b/i.test(title)) {
    return { requires_handoff: true, reason: 'challenge_page_title' };
  }

  return { requires_handoff: false, reason: '' };
}
