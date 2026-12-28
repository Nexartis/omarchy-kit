// SPDX-License-Identifier: MIT
// Compact CDP Accessibility.getFullAXTree filter -> stable @e1..@eN refs.
// Enforces INV-BB-02 by redacting password/secret field values and never exporting cookies/tokens.

const INTERACTIVE_ROLES = new Set([
  'button',
  'link',
  'textbox',
  'searchbox',
  'combobox',
  'checkbox',
  'radio',
  'switch',
  'menuitem',
  'tab',
  'slider',
  'spinbutton',
  'option',
]);

const SEMANTIC_ROLES = new Set([
  'heading',
  'status',
  'alert',
  'dialog',
  'main',
  'navigation',
  'article',
  'img',
]);

function readProp(node, propName) {
  const props = Array.isArray(node?.properties) ? node.properties : [];
  for (const p of props) {
    if (p?.name === propName) return p?.value?.value;
  }
  return undefined;
}

function isSensitiveInput(role, name, inputType) {
  if (inputType === 'password') return true;
  if (role === 'textbox' && /\b(password|passcode|secret|api[ _-]?key|token|otp|2fa|cvv|ssn)\b/i.test(name)) {
    return true;
  }
  return false;
}

function sanitizeLineText(s) {
  return String(s || '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
    .slice(0, 200);
}

export function buildCompactAxSnapshot(axNodes = [], options = {}) {
  const interactiveOnly = options.interactiveOnly !== false;
  const maxNodes = Math.min(Math.max(Number(options.maxNodes) || 250, 10), 500);
  const refs = {};
  const lines = [];
  let seq = 0;

  for (const node of axNodes) {
    if (seq >= maxNodes) break;
    if (!node || node.ignored) continue;
    const role = String(node.role?.value || '').trim().toLowerCase();
    if (!role) continue;
    const isInteractive = INTERACTIVE_ROLES.has(role);
    const isSemantic = SEMANTIC_ROLES.has(role);
    if (interactiveOnly ? !isInteractive : (!isInteractive && !isSemantic)) continue;

    const name = sanitizeLineText(node.name?.value || '');
    const description = sanitizeLineText(node.description?.value || '');
    const inputType = String(readProp(node, 'inputType') || node.inputType || '').trim().toLowerCase();
    const testId = sanitizeLineText(readProp(node, 'testId') || node.testId || '');
    const tagName = String(readProp(node, 'tagName') || node.tagName || '').trim().toLowerCase();
    const rawVal = node.value?.value;

    const ref = `@e${++seq}`;
    const sensitive = isSensitiveInput(role, name, inputType);
    const displayValue = rawVal !== undefined && rawVal !== ''
      ? (sensitive ? '[REDACTED]' : sanitizeLineText(rawVal))
      : '';

    refs[ref] = {
      ref,
      backendDOMNodeId: node.backendDOMNodeId ?? null,
      role,
      name,
      aria_label: description || name,
      test_id: testId,
      tag_name: tagName,
      input_type: inputType,
      sensitive,
    };

    const parts = [ref, role];
    if (name) parts.push(`"${name.replace(/"/g, '\\"')}"`);
    if (testId) parts.push(`[testid=${testId}]`);
    if (displayValue) parts.push(`value="${displayValue.replace(/"/g, '\\"')}"`);
    lines.push(parts.join(' '));
  }

  return {
    snapshot_text: lines.join('\n'),
    ref_count: seq,
    refs,
  };
}
