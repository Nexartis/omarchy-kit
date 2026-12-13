// SPDX-License-Identifier: MIT
.pragma library

function plainText(raw, maxLen) {
    if (raw === undefined || raw === null) {
        return ""
    }
    var s = String(raw)
    // Strip NUL, control chars (preserving spaces), and Unicode Bidi overrides (CVE-2021-42574)
    s = s.replace(/[\u0000-\u001F\u007F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, " ")
    s = s.replace(/\s+/g, " ").trim()
    var cap = (typeof maxLen === "number" && maxLen > 0) ? maxLen : 4096
    if (s.length > cap) {
        s = s.slice(0, Math.max(0, cap - 1)) + "…"
    }
    return s
}

function escapeHtml(raw) {
    var s = plainText(raw, 8192)
    return s
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;")
}

function redactUntrustedTag(raw) {
    var s = plainText(raw, 4096)
    return s.replace(/<\/?untrusted>/gi, "[untrusted]")
}

function safeDisplayUrl(raw) {
    if (raw === undefined || raw === null) {
        return ""
    }
    var s = String(raw).replace(/[\u0000-\u001F\u007F\s]/g, "")
    var lower = s.toLowerCase()
    if (lower.indexOf("https://") !== 0 && lower.indexOf("http://") !== 0 && lower.indexOf("omarchy://") !== 0) {
        return ""
    }
    // Strip userinfo credentials if present before '@' in authority
    var schemeEnd = s.indexOf("://")
    if (schemeEnd >= 0) {
        var authStart = schemeEnd + 3
        var pathStart = s.indexOf("/", authStart)
        var authEnd = pathStart >= 0 ? pathStart : s.length
        var auth = s.slice(authStart, authEnd)
        var atIdx = auth.lastIndexOf("@")
        if (atIdx >= 0) {
            s = s.slice(0, authStart) + auth.slice(atIdx + 1) + s.slice(authEnd)
        }
    }
    return plainText(s, 512)
}

function truncateMiddle(raw, maxLen) {
    var s = plainText(raw, 1024)
    var cap = (typeof maxLen === "number" && maxLen >= 8) ? maxLen : 24
    if (s.length <= cap) {
        return s
    }
    var head = Math.floor((cap - 1) / 2)
    var tail = cap - 1 - head
    return s.slice(0, head) + "…" + s.slice(s.length - tail)
}
