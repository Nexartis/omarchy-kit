// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  FORBIDDEN_WALLET_IDS,
  PINNED_EXTENSION_ID,
  isAllowedHttpOrigin,
  isMailBlockedUrl,
  verifyExtensionAirGap,
} from '../src/airgap.js';
import { buildCompactAxSnapshot } from '../src/ax-snapshot.js';
import { BridgeWsClient } from '../src/bridge-client.js';
import { classifyAction, detectHandoffWall } from '../src/classifier.js';
import { TabLeaseManager } from '../src/lease-manager.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const EXT_DIR = resolve(HERE, '..');
const VECTOR_PATH = resolve(EXT_DIR, '../../spec/vectors/browser_scope_v1.json');

test('manifest.json pins deterministic extension ID with zero cookies/nativeMessaging permissions', () => {
  const manifest = JSON.parse(readFileSync(resolve(EXT_DIR, 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(!manifest.permissions.includes('cookies'));
  assert.ok(!manifest.permissions.includes('nativeMessaging'));
  assert.ok(manifest.permissions.includes('debugger'));
  assert.ok(manifest.permissions.includes('tabGroups'));
  assert.ok(manifest.permissions.includes('management'));

  const der = Buffer.from(manifest.key, 'base64');
  const digest = createHash('sha256').update(der).digest().subarray(0, 16);
  let computedId = '';
  for (const b of digest) {
    computedId += String.fromCharCode(97 + (b >> 4)) + String.fromCharCode(97 + (b & 0x0f));
  }
  assert.equal(computedId, PINNED_EXTENSION_ID);
});

test('airgap.js blocks wallets, mail.google.com, file://, and port 9222', () => {
  assert.equal(isMailBlockedUrl('https://mail.google.com/mail/u/0/#inbox'), true);
  assert.equal(isAllowedHttpOrigin('https://mail.google.com'), false);
  assert.equal(isAllowedHttpOrigin('file:///etc/passwd'), false);
  assert.equal(isAllowedHttpOrigin('http://127.0.0.1:9222/json/version'), false);
  assert.equal(isAllowedHttpOrigin('http://127.0.0.1:5173/studio'), true);
  assert.equal(isAllowedHttpOrigin('https://x.com/compose/post'), true);

  const clean = verifyExtensionAirGap([{ id: PINNED_EXTENSION_ID }]);
  assert.equal(clean.ok, true);
  assert.deepEqual(clean.walletExtensions, []);

  for (const wid of FORBIDDEN_WALLET_IDS) {
    const dirty = verifyExtensionAirGap([{ id: PINNED_EXTENSION_ID }, { id: wid }]);
    assert.equal(dirty.ok, false);
    assert.deepEqual(dirty.walletExtensions, [wid]);
  }
});

test('classifier.js matches every vector in spec/vectors/browser_scope_v1.json (C++ parity)', () => {
  const vec = JSON.parse(readFileSync(VECTOR_PATH, 'utf8'));
  assert.equal(vec.pinned_extension_id, PINNED_EXTENSION_ID);

  for (const c of vec.classifier_cases) {
    const out = classifyAction(c.origin, c.action, c.target);
    assert.equal(out.decision, c.expected_decision, `decision mismatch on ${c.name}`);
    assert.equal(out.category, c.expected_category, `category mismatch on ${c.name}`);
  }

  for (const h of vec.handoff_cases) {
    const out = detectHandoffWall(h.url, h.signals);
    assert.equal(out.requires_handoff, h.expected_handoff, `handoff mismatch on ${h.name}`);
  }
});

test('ax-snapshot.js generates @eN refs and redacts password/secret fields (INV-BB-02)', () => {
  const snap = buildCompactAxSnapshot([
    { backendDOMNodeId: 10, role: { value: 'textbox' }, name: { value: "What's happening?" }, value: { value: 'Hello world' } },
    { backendDOMNodeId: 11, role: { value: 'textbox' }, name: { value: 'Password' }, properties: [{ name: 'inputType', value: { value: 'password' } }], value: { value: 's3cr3t!' } },
    { backendDOMNodeId: 12, role: { value: 'button' }, name: { value: 'Post' }, properties: [{ name: 'testId', value: { value: 'tweetButton' } }] },
  ]);
  assert.equal(snap.ref_count, 3);
  assert.ok(snap.snapshot_text.includes('@e1 textbox "What\'s happening?"'));
  assert.ok(snap.snapshot_text.includes('[REDACTED]'));
  assert.ok(!snap.snapshot_text.includes('s3cr3t!'));
  assert.equal(snap.refs['@e3'].test_id, 'tweetButton');
});

test('TabLeaseManager enforces colored tab groups, cross-lease isolation, and releaseAll', async () => {
  let nextTab = 10;
  let nextGroup = 1;
  const attached = new Set();
  const groupMeta = new Map();
  const mockChrome = {
    tabs: {
      create: async ({ url }) => ({ id: nextTab++, url }),
      group: async ({ tabIds }) => { const g = nextGroup++; groupMeta.set(g, { tabIds }); return g; },
      update: async (id, opts) => ({ id, ...opts }),
      remove: async () => {},
    },
    tabGroups: {
      update: async (gid, opts) => { groupMeta.set(gid, { ...groupMeta.get(gid), ...opts }); },
    },
    debugger: {
      attach: async ({ tabId }) => { attached.add(tabId); },
      detach: async ({ tabId }) => { attached.delete(tabId); },
      sendCommand: async ({ tabId }, method) => ({ tabId, method }),
    },
  };

  const mgr = new TabLeaseManager(mockChrome);
  const l1 = await mgr.acquire({ lease_id: 'bl_1', session_id: 'x_launch', color: 'blue', origin: 'https://x.com' });
  const l2 = await mgr.acquire({ lease_id: 'bl_2', session_id: 'li_draft', color: 'green', origin: 'https://www.linkedin.com' });
  assert.notEqual(l1.tab_id, l2.tab_id);
  assert.equal(groupMeta.get(l1.group_id).color, 'blue');
  assert.equal(groupMeta.get(l2.group_id).color, 'green');
  assert.equal(attached.size, 2);

  // INV-BB-10: mail.google.com rejected
  await assert.rejects(() => mgr.acquire({ lease_id: 'bl_bad', session_id: 'gmail', origin: 'https://mail.google.com' }), /gmail_protocol_boundary/);

  // Unknown lease fails closed
  await assert.rejects(() => mgr.sendDebuggerCommand('bl_unknown', 'Page.navigate'), /lease_not_found_or_detached/);

  // INV-BB-08: releaseAll detaches chrome.debugger from every leased tab
  const rel = await mgr.releaseAll();
  assert.equal(rel.released_count, 2);
  assert.equal(attached.size, 0);
});

test('BridgeWsClient refuses wallet extensions before opening WebSocket', async () => {
  let wsOpened = false;
  const client = new BridgeWsClient({
    webSocketFactory: () => { wsOpened = true; return {}; },
    getExtensions: async () => [{ id: PINNED_EXTENSION_ID }, { id: FORBIDDEN_WALLET_IDS[0] }],
    onRequest: async () => ({}),
  });
  await assert.rejects(
    () => client.connect({ ws_url: 'ws://127.0.0.1:19999/bridge', token: 'a'.repeat(64) }),
    /wallet_extension_detected/
  );
  assert.equal(wsOpened, false);
});
