// Advanced SDS Secrets & Raw Routing Snapshot Tab (Admin).

import { api } from '../core/api.js';
import { esc } from '../core/format.js';
import { roleFlags, state } from '../core/store.js';
import { icon } from '../ui/icons.js';
import { confirmModal } from '../ui/modal.js';
import { copyText, showToast } from '../ui/toast.js';

export function createAdvancedTab() {
  let rootEl = null;

  function mount(el) {
    rootEl = el;
    el.innerHTML = `
      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('server')}<span>动态网关监听入口 (xDS LDS)</span></h3>
            <p class="panel-subtitle">统一编排数据面 HTTP/HTTPS 监听端口、SNI 域名与 SDS TLS 证书，通过 LDS 热下发至 go-voy 节点。</p>
          </div>
        </div>

        <div class="row mb-sm">
          <input id="lsName" class="input-inline" type="text" placeholder="名称 (如 ai_ingress_http)" />
          <input id="lsAddr" class="input-inline" type="text" value="0.0.0.0" placeholder="绑定地址" />
          <input id="lsPort" class="input-inline" type="number" min="1" max="65535" value="10080" placeholder="端口" />
          <select id="lsProto" class="input-inline">
            <option value="HTTP">HTTP</option>
            <option value="HTTPS">HTTPS</option>
          </select>
          <input id="lsRoute" class="input-inline" type="text" value="ai_routes" placeholder="RouteConfig (ai_routes)" />
          <input id="lsTLS" class="input-inline" type="text" placeholder="TLS Secret (HTTPS 必填)" />
          <button type="button" class="btn btn-primary" data-adv-action="putListener">保存并热下发</button>
        </div>

        <div class="table-wrap mt-md">
          <table>
            <thead>
              <tr>
                <th>名称</th>
                <th>监听地址</th>
                <th>协议</th>
                <th>绑定路由 (RDS)</th>
                <th>TLS 证书 (SDS)</th>
                <th>来源</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody id="tblListeners"></tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('lock')}<span>底层密钥托管库 (SDS) — 高级操作</span></h3>
            <p class="panel-subtitle">直接管理 TLS 证书、CA 信任链、VK_HMAC 签名密钥或原始加密凭证。</p>
          </div>
        </div>

        <div class="row mb-sm">
          <label for="secTeam" class="sr-only">密钥归属作用域</label>
          <select id="secTeam" class="input-inline"></select>
          <label for="secName" class="sr-only">密钥名称</label>
          <input id="secName" class="input-inline" type="text" placeholder="名称 (如 sds/vk-hmac-v1)" />
          <label for="secKind" class="sr-only">密钥类型</label>
          <select id="secKind" class="input-inline">
            <option value="GENERIC">GENERIC</option>
            <option value="TLS_CERTIFICATE">TLS_CERTIFICATE</option>
            <option value="VALIDATION_CONTEXT">VALIDATION_CONTEXT</option>
          </select>
          <label for="secPurpose" class="sr-only">密钥用途</label>
          <select id="secPurpose" class="input-inline">
            <option value="PROVIDER_CREDENTIAL">PROVIDER_CREDENTIAL</option>
            <option value="VK_HMAC">VK_HMAC</option>
            <option value="LISTENER_TLS">LISTENER_TLS</option>
            <option value="UPSTREAM_TLS">UPSTREAM_TLS</option>
            <option value="CLIENT_CA">CLIENT_CA</option>
          </select>
          <label for="secValue" class="sr-only">密钥明文</label>
          <input id="secValue" class="input-inline input-wide" type="password" placeholder="密钥明文 (GENERIC)" />
          <button type="button" class="btn btn-primary" data-adv-action="putSecret">加密保存</button>
        </div>

        <div id="secPEMFields" class="form-grid hidden mt-sm">
          <div class="form-item">
            <label for="secCertPEM">Cert PEM / CA PEM</label>
            <textarea id="secCertPEM" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
          </div>
          <div class="form-item" id="secKeyPEMWrap">
            <label for="secKeyPEM">Private Key PEM (TLS_CERTIFICATE)</label>
            <textarea id="secKeyPEM" rows="3" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>
          </div>
        </div>

        <div class="table-wrap mt-md">
          <table>
            <thead>
              <tr>
                <th>名称</th>
                <th>归属</th>
                <th>类型</th>
                <th>用途</th>
                <th>版本</th>
                <th>SHA-256 摘要</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody id="tblSecrets"></tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${icon('fileCode')}<span>底层 Clusters / ProviderPools / Routes 原始配置（只读排查）</span></h3>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" data-adv-action="copyDump">
            ${icon('copy', 'icon-sm')} 复制 JSON
          </button>
        </div>
        <pre id="routingDump">{}</pre>
      </div>
    `;

    el.querySelector('#secTeam').addEventListener('change', loadSecrets);
    el.querySelector('#secKind').addEventListener('change', syncKindFields);
    el.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-adv-action]');
      if (!btn) return;
      const act = btn.dataset.advAction;
      try {
        if (act === 'putListener') {
          const name = el.querySelector('#lsName').value.trim();
          const port = Number(el.querySelector('#lsPort').value);
          if (!name || !port) {
            showToast('请填写监听名称与合法端口', 'err');
            return;
          }
          await api('PUT', `/api/v1/listeners/${encodeURIComponent(name)}`, {
            address: el.querySelector('#lsAddr').value.trim() || '0.0.0.0',
            port,
            protocol: el.querySelector('#lsProto').value,
            route_config_name: el.querySelector('#lsRoute').value.trim() || 'ai_routes',
            tls_cert_secret: el.querySelector('#lsTLS').value.trim(),
          });
          showToast(`监听 ${name} 已保存并触发 LDS 下发`);
          await loadListeners();
        } else if (act === 'deleteListener') {
          const name = btn.dataset.name;
          const ok = await confirmModal({
            title: `删除动态监听 ${name}`,
            message: '删除后数据面将优雅排空并关闭该动态监听端口，确认删除吗？',
            confirmText: '确认删除',
            danger: true,
          });
          if (!ok) return;
          await api('DELETE', `/api/v1/listeners/${encodeURIComponent(name)}`);
          showToast('监听已删除');
          await loadListeners();
        } else if (act === 'putSecret') {
          const team = el.querySelector('#secTeam').value;
          const kind = el.querySelector('#secKind').value;
          const path = team ? `/api/v1/teams/${encodeURIComponent(team)}/secrets` : '/api/v1/secrets';
          const payload = {
            name: el.querySelector('#secName').value.trim(),
            kind,
            purpose: el.querySelector('#secPurpose').value,
          };
          if (kind === 'TLS_CERTIFICATE') {
            payload.cert_pem = el.querySelector('#secCertPEM').value;
            payload.key_pem = el.querySelector('#secKeyPEM').value;
          } else if (kind === 'VALIDATION_CONTEXT') {
            payload.ca_pem = el.querySelector('#secCertPEM').value;
          } else {
            payload.value = el.querySelector('#secValue').value;
          }
          await api('POST', path, payload);
          el.querySelector('#secValue').value = '';
          el.querySelector('#secCertPEM').value = '';
          el.querySelector('#secKeyPEM').value = '';
          showToast('密钥已加密保存');
          await loadSecrets();
        } else if (act === 'deleteSecret') {
          const name = btn.dataset.name;
          const ownerTeam = btn.dataset.team || '';
          const ok = await confirmModal({
            title: `删除底层密钥 ${name}`,
            message: '删除后依赖该密钥的提供方或监听证书可能失效，确认删除吗？',
            confirmText: '确认删除',
            danger: true,
          });
          if (!ok) return;
          const encName = String(name).split('/').map(encodeURIComponent).join('/');
          const path = ownerTeam
            ? `/api/v1/teams/${encodeURIComponent(ownerTeam)}/secrets/${encName}`
            : `/api/v1/secrets/${encName}`;
          await api('DELETE', path);
          showToast('密钥已删除');
          await loadSecrets();
        } else if (act === 'copyDump') {
          await copyText(el.querySelector('#routingDump').textContent, '原始路由 JSON', btn);
        }
      } catch (err) {
        showToast(err.message, 'err');
      }
    });
  }

  function syncKindFields() {
    const kind = rootEl.querySelector('#secKind').value;
    const isPEM = kind === 'TLS_CERTIFICATE' || kind === 'VALIDATION_CONTEXT';
    rootEl.querySelector('#secValue').classList.toggle('hidden', isPEM);
    rootEl.querySelector('#secPEMFields').classList.toggle('hidden', !isPEM);
    rootEl.querySelector('#secKeyPEMWrap').classList.toggle('hidden', kind !== 'TLS_CERTIFICATE');
  }

  async function loadListeners() {
    if (!rootEl || !roleFlags().isAdmin) return;
    const items = (await api('GET', '/api/v1/listeners').catch(() => [])) || [];
    rootEl.querySelector('#tblListeners').innerHTML =
      items
        .map(
          (l) => `<tr>
            <td><code>${esc(l.name)}</code></td>
            <td><code>${esc((l.address || '0.0.0.0') + ':' + l.port)}</code></td>
            <td><span class="badge ${l.protocol === 'HTTPS' ? 'ok' : 'info'}">${esc(l.protocol || 'HTTP')}</span></td>
            <td><code>${esc(l.route_config_name)}</code></td>
            <td>${l.tls_cert_secret ? `<code>${esc(l.tls_cert_secret)}</code>` : '—'}</td>
            <td><span class="badge neutral">${esc(l.source || 'UI_API')}</span></td>
            <td><button type="button" class="btn btn-danger btn-xs" data-adv-action="deleteListener" data-name="${esc(l.name)}">${icon('trash', 'icon-sm')} 删除</button></td>
          </tr>`
        )
        .join('') || '<tr><td colspan="7"><div class="empty-state"><div class="empty-state-title">尚未配置动态 LDS 监听（数据面将使用引导文件默认监听）</div></div></td></tr>';
  }

  async function loadSecrets() {
    if (!rootEl || !roleFlags().isAdmin) return;
    const team = rootEl.querySelector('#secTeam').value;
    const path = team ? `/api/v1/teams/${encodeURIComponent(team)}/secrets` : '/api/v1/secrets';
    const secrets = (await api('GET', path).catch(() => [])) || [];
    rootEl.querySelector('#tblSecrets').innerHTML =
      secrets
        .map(
          (s) => `<tr>
            <td><code>${esc(s.name)}</code></td>
            <td>${s.owner_team_id ? `<span class="badge info">${esc(s.owner_team_id)}</span>` : '<span class="badge warn">平台全局</span>'}</td>
            <td><span class="badge neutral">${esc(s.kind)}</span></td>
            <td>${esc(s.purpose)}</td>
            <td class="num">v${s.active_version}</td>
            <td><code>${esc((s.payload_sha256 || '').slice(0, 12))}…</code></td>
            <td><button type="button" class="btn btn-danger btn-xs" data-adv-action="deleteSecret" data-name="${esc(s.name)}" data-team="${esc(s.owner_team_id || '')}">${icon('trash', 'icon-sm')} 删除</button></td>
          </tr>`
        )
        .join('') || '<tr><td colspan="7"><div class="empty-state"><div class="empty-state-title">当前作用域暂无密钥</div></div></td></tr>';
  }

  function render() {
    if (!rootEl || !state.me) return;
    const f = roleFlags();
    const sel = rootEl.querySelector('#secTeam');
    const prev = sel.value;
    sel.innerHTML =
      (f.isAdmin ? '<option value="">平台全局密钥</option>' : '') +
      state.teams.map((t) => `<option value="${esc(t.team_id)}">团队专属: ${esc(t.team_id)}</option>`).join('');
    if (prev && Array.from(sel.options).some((o) => o.value === prev)) sel.value = prev;
  }

  async function load() {
    render();
    if (!roleFlags().isAdmin) return;
    const [, , clusters, pools, routes, listeners] = await Promise.all([
      loadListeners(),
      loadSecrets(),
      api('GET', '/api/v1/clusters').catch(() => []),
      api('GET', '/api/v1/provider-pools').catch(() => []),
      api('GET', '/api/v1/routes').catch(() => []),
      api('GET', '/api/v1/listeners').catch(() => []),
    ]);
    rootEl.querySelector('#routingDump').textContent = JSON.stringify(
      { listeners, clusters, provider_pools: pools, routes },
      null,
      2
    );
  }

  return { mount, render, load };
}
