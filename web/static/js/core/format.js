// Pure formatting, escaping, RBAC, and snippet helper functions (DOM-free for easy unit testing).

export function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function splitModelInput(raw) {
  const out = [];
  String(raw || '')
    .split(/[,\n\r]+/)
    .forEach((part) => {
      const s = part.trim();
      if (s && !out.includes(s)) out.push(s);
    });
  return out;
}

export function splitFirstKey(raw) {
  const parts = String(raw || '')
    .split(/[,\n\r]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts[0] : '';
}

export function computeRoleFlags(me) {
  const isAdmin = !!(me && me.is_platform_admin);
  const roles = me && me.team_roles ? Object.values(me.team_roles) : [];
  const hasAnyTeam = roles.length > 0;
  const canManageMembers = isAdmin || roles.some((r) => r === 'ROLE_OWNER' || r === 'ROLE_ADMIN');
  const canWriteVK = isAdmin || roles.some((r) => r === 'ROLE_OWNER' || r === 'ROLE_ADMIN' || r === 'ROLE_MEMBER');
  const canReadAudit = isAdmin || roles.some((r) => r === 'ROLE_OWNER' || r === 'ROLE_ADMIN' || r === 'ROLE_VIEWER');
  return { isAdmin, hasAnyTeam, canManageMembers, canWriteVK, canReadAudit };
}

export function canAccessRoleGate(gate, flags) {
  if (!gate) return true;
  if (gate === 'admin') return flags.isAdmin;
  if (gate === 'team_admin') return flags.canManageMembers;
  if (gate === 'team_or_admin') return flags.isAdmin || flags.hasAnyTeam;
  if (gate === 'audit') return flags.canReadAudit;
  return true;
}

export function fullDPBaseForPath(dataPlaneBase, basePath) {
  const p = basePath || '/v1';
  try {
    return new URL(dataPlaneBase).origin + p;
  } catch {
    return dataPlaneBase;
  }
}

export function formatNumber(n) {
  const v = Number(n || 0);
  if (!Number.isFinite(v)) return '0';
  if (Math.abs(v) >= 1_000_000) return (v / 1_000_000).toFixed(2).replace(/\.?0+$/, '') + 'M';
  if (Math.abs(v) >= 10_000) return (v / 1_000).toFixed(1).replace(/\.0$/, '') + 'K';
  return v.toLocaleString('en-US');
}

export function formatSpendMicros(micros) {
  const usd = Number(micros || 0) / 1_000_000;
  if (!Number.isFinite(usd)) return '$0.0000';
  if (usd >= 100) return '$' + usd.toFixed(2);
  if (usd >= 1) return '$' + usd.toFixed(3);
  return '$' + usd.toFixed(4);
}

export function parseBudgetUSDToMicros(raw, { allowZeroClear = false } = {}) {
  const s = String(raw ?? '').trim();
  if (s === '') {
    return { ok: true, micros: allowZeroClear ? 0 : null };
  }
  const num = Number(s);
  if (!Number.isFinite(num) || num < 0) {
    return { ok: false, micros: null, error: '金额上限必须为合法的非负数字（单位 USD）' };
  }
  if (num === 0) {
    if (allowZeroClear) return { ok: true, micros: 0 };
    return { ok: false, micros: null, error: '金额上限必须大于 0（留空表示不限）' };
  }
  const micros = Math.round(num * 1_000_000);
  if (micros <= 0) {
    return { ok: false, micros: null, error: '金额上限不能小于 $0.000001' };
  }
  return { ok: true, micros };
}

export function formatBudgetUSDInput(micros) {
  const v = Number(micros || 0);
  if (!Number.isFinite(v) || v <= 0) return '';
  return (v / 1_000_000).toFixed(6).replace(/\.?0+$/, '');
}

export function formatBudgetStatus(usedMicros, limitMicros) {
  const limit = Number(limitMicros || 0);
  if (!Number.isFinite(limit) || limit <= 0) {
    return {
      hasLimit: false,
      exhausted: false,
      nearLimit: false,
      limitText: '不限',
      usedText: '',
      remainingText: '',
      pct: 0,
    };
  }
  const hasUsed = usedMicros !== null && usedMicros !== undefined && Number.isFinite(Number(usedMicros));
  const used = hasUsed ? Math.max(0, Number(usedMicros)) : null;
  const remaining = used !== null ? Math.max(0, limit - used) : null;
  const pct = used !== null ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  return {
    hasLimit: true,
    exhausted: remaining !== null && remaining <= 0,
    nearLimit: remaining !== null && remaining > 0 && pct >= 80,
    limitText: formatSpendMicros(limit),
    usedText: used !== null ? formatSpendMicros(used) : '',
    remainingText: remaining !== null ? formatSpendMicros(remaining) : '',
    pct,
  };
}

export function formatDuration(ms) {
  const v = Number(ms || 0);
  if (!Number.isFinite(v) || v <= 0) return '0ms';
  if (v >= 1000) return (v / 1000).toFixed(2) + 's';
  return Math.round(v) + 'ms';
}

export function formatTimestamp(ts) {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  const pad = (x) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function buildClientSnippet(lang, { baseURL, token = 'vk_your_virtual_key', model = 'deepseek-chat' }) {
  const cleanBase = String(baseURL || '').replace(/\/+$/, '');
  if (lang === 'python') {
    return `from openai import OpenAI

client = OpenAI(
    base_url="${cleanBase}",
    api_key="${token}",
)

resp = client.chat.completions.create(
    model="${model}",
    messages=[{"role": "user", "content": "你好，介绍一下 AI Gateway"}],
)
print(resp.choices[0].message.content)`;
  }
  if (lang === 'node') {
    return `import OpenAI from "openai";

const client = new OpenAI({
  baseURL: "${cleanBase}",
  apiKey: "${token}",
});

const resp = await client.chat.completions.create({
  model: "${model}",
  messages: [{ role: "user", content: "你好，介绍一下 AI Gateway" }],
});
console.log(resp.choices[0].message.content);`;
  }
  return `curl ${cleanBase}/chat/completions \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer ${token}" \\
  -d '{"model":"${model}","messages":[{"role":"user","content":"你好"}]}'`;
}
