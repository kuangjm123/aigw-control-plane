// Standalone Authentication view (Login, Register, Bearer Token).

import { api, setTokens } from '../core/api.js';
import { state, toggleTheme } from '../core/store.js';
import { icon } from '../ui/icons.js';

export function mountAuthView(container, { onAuthenticated }) {
  container.innerHTML = `
    <div class="auth-theme-toggle">
      <button id="authThemeBtn" type="button" class="btn btn-secondary btn-icon" aria-label="切换明暗主题">
        ${icon(state.theme === 'dark' ? 'sun' : 'moon')}
      </button>
    </div>
    <div class="auth-card">
      <div class="auth-logo">
        <div class="brand-mark">${icon('sparkles', 'icon-lg')}</div>
        <h1>AI Gateway Control Plane</h1>
        <p class="auth-sub">安全、高观测性的企业级大模型网关控制台</p>
      </div>

      <div class="auth-tabs" role="tablist" aria-label="认证模式">
        <button id="tabBtnLogin" type="button" role="tab" aria-selected="true" class="active" data-auth-mode="login">账号登录</button>
        <button id="tabBtnReg" type="button" role="tab" aria-selected="false" data-auth-mode="register">注册新账号</button>
      </div>

      <div id="authErr" class="callout err hidden" role="alert"></div>

      <form id="loginForm">
        <div class="auth-field">
          <label for="loginUser">用户名</label>
          <input id="loginUser" type="text" required autocomplete="username" placeholder="输入用户名" />
        </div>
        <div class="auth-field">
          <label for="loginPass">密码</label>
          <div class="input-password-wrap">
            <input id="loginPass" type="password" required autocomplete="current-password" placeholder="输入密码" />
            <button type="button" class="btn btn-ghost btn-icon btn-sm input-password-toggle" data-toggle-pass="loginPass" aria-label="显示或隐藏密码">
              ${icon('eye', 'icon-sm')}
            </button>
          </div>
        </div>
        <button id="btnLoginSubmit" class="btn btn-primary btn-block" type="submit">登录控制台</button>
      </form>

      <form id="regForm" class="hidden">
        <div class="auth-field">
          <label for="regUser">用户名（3–48 位）</label>
          <input id="regUser" type="text" required minlength="3" maxlength="48" autocomplete="username" placeholder="例如 alice" />
        </div>
        <div class="auth-field">
          <label for="regEmail">邮箱</label>
          <input id="regEmail" type="email" required autocomplete="email" placeholder="alice@company.com" />
        </div>
        <div class="auth-field">
          <label for="regPass">密码（至少 8 位）</label>
          <div class="input-password-wrap">
            <input id="regPass" type="password" required minlength="8" autocomplete="new-password" placeholder="至少 8 位字符" />
            <button type="button" class="btn btn-ghost btn-icon btn-sm input-password-toggle" data-toggle-pass="regPass" aria-label="显示或隐藏密码">
              ${icon('eye', 'icon-sm')}
            </button>
          </div>
        </div>
        <div class="auth-field">
          <label for="regPass2">确认密码</label>
          <input id="regPass2" type="password" required minlength="8" autocomplete="new-password" placeholder="再次输入密码" />
        </div>
        <button id="btnRegSubmit" class="btn btn-primary btn-block" type="submit">注册并登录</button>
      </form>

      <div class="auth-divider">或使用 API / Admin Bearer Token</div>
      <div class="row">
        <label for="tokenInput" class="sr-only">Bearer Token</label>
        <input id="tokenInput" class="flex-1" type="password" placeholder="cpk_... 或 Admin Token" />
        <button id="btnTokenLogin" class="btn btn-secondary" type="button">进入</button>
      </div>
    </div>
  `;

  const errEl = container.querySelector('#authErr');
  const loginForm = container.querySelector('#loginForm');
  const regForm = container.querySelector('#regForm');
  const tabLogin = container.querySelector('#tabBtnLogin');
  const tabReg = container.querySelector('#tabBtnReg');

  function showErr(msg) {
    errEl.textContent = msg;
    errEl.classList.remove('hidden');
  }

  function clearErr() {
    errEl.textContent = '';
    errEl.classList.add('hidden');
  }

  function switchMode(mode) {
    clearErr();
    const isLogin = mode === 'login';
    tabLogin.classList.toggle('active', isLogin);
    tabLogin.setAttribute('aria-selected', String(isLogin));
    tabReg.classList.toggle('active', !isLogin);
    tabReg.setAttribute('aria-selected', String(!isLogin));
    loginForm.classList.toggle('hidden', !isLogin);
    regForm.classList.toggle('hidden', isLogin);
  }

  container.addEventListener('click', (e) => {
    const modeBtn = e.target.closest('[data-auth-mode]');
    if (modeBtn) {
      switchMode(modeBtn.dataset.authMode);
      return;
    }
    const passBtn = e.target.closest('[data-toggle-pass]');
    if (passBtn) {
      const target = container.querySelector('#' + passBtn.dataset.togglePass);
      if (target) {
        const show = target.type === 'password';
        target.type = show ? 'text' : 'password';
        passBtn.innerHTML = icon(show ? 'eyeOff' : 'eye', 'icon-sm');
      }
      return;
    }
    if (e.target.closest('#authThemeBtn')) {
      const next = toggleTheme();
      const btn = container.querySelector('#authThemeBtn');
      if (btn) btn.innerHTML = icon(next === 'dark' ? 'sun' : 'moon');
      return;
    }
    if (e.target.closest('#btnTokenLogin')) {
      handleTokenLogin();
    }
  });

  container.querySelector('#tokenInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      handleTokenLogin();
    }
  });

  async function handleTokenLogin() {
    clearErr();
    const v = container.querySelector('#tokenInput').value.trim();
    if (!v) {
      showErr('请输入有效的 Bearer Token');
      return;
    }
    setTokens(v, '');
    await onAuthenticated();
  }

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearErr();
    const btn = container.querySelector('#btnLoginSubmit');
    btn.disabled = true;
    try {
      const res = await api(
        'POST',
        '/api/v1/auth/login',
        {
          username: container.querySelector('#loginUser').value.trim(),
          password: container.querySelector('#loginPass').value,
        },
        { skipAuthRefresh: true }
      );
      setTokens(res.access_token || '', res.refresh_token || '');
      await onAuthenticated();
    } catch (err) {
      showErr('登录失败：' + err.message);
    } finally {
      btn.disabled = false;
    }
  });

  regForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearErr();
    const p1 = container.querySelector('#regPass').value;
    const p2 = container.querySelector('#regPass2').value;
    if (p1 !== p2) {
      showErr('两次输入的密码不一致');
      return;
    }
    const btn = container.querySelector('#btnRegSubmit');
    btn.disabled = true;
    try {
      const res = await api(
        'POST',
        '/api/v1/auth/register',
        {
          username: container.querySelector('#regUser').value.trim(),
          email: container.querySelector('#regEmail').value.trim(),
          password: p1,
        },
        { skipAuthRefresh: true }
      );
      if (res && res.access_token) {
        setTokens(res.access_token, res.refresh_token || '');
        await onAuthenticated();
      } else {
        switchMode('login');
        showErr('注册成功，请使用账号密码或 Token 登录');
      }
    } catch (err) {
      showErr('注册失败：' + err.message);
    } finally {
      btn.disabled = false;
    }
  });

  return {
    showError: showErr,
    clearError: clearErr,
    syncTheme() {
      const btn = container.querySelector('#authThemeBtn');
      if (btn) btn.innerHTML = icon(state.theme === 'dark' ? 'sun' : 'moon');
    },
  };
}
