// Port Guard 前端小工具：概览自动刷新 + 配置页模块级保存。
(function () {
  'use strict';
  var path = window.location.pathname;
  if (path === '/') setupDashboard();
  if (path === '/config') { setupSectionSaves(); setupNotifyTest(); }
  if (path === '/proxy') setupProxyLogs();

  function setupDashboard() {
    setInterval(async function () {
      try {
        const res = await fetch('/api/status', { credentials: 'same-origin' });
        if (!res.ok) return;
        const s = await res.json();
        const cards = document.querySelectorAll('.card .value');
        if (cards.length >= 4 && s.proxy) {
          cards[0].textContent = s.attacks_24h;
          cards[1].textContent = s.active_bans;
          cards[2].textContent = s.proxy.total || 0;
          cards[3].textContent = (s.proxy.ports || []).length;
        }
      } catch (e) { /* 静默失败，不影响页面 */ }
    }, 15000);
  }

  function setupProxyLogs() {
    var body = document.getElementById('fwdLogBody');
    var box = document.getElementById('fwdLogBox');
    if (!body) return;
    var autoScroll = document.getElementById('fwdLogAutoScroll');
    // 用户往上翻看历史时暂停跟随，滚回底部后自动恢复
    var following = true;
    if (box) {
      box.addEventListener('scroll', function () {
        var gap = box.scrollHeight - box.scrollTop - box.clientHeight;
        following = gap < 24;
      });
    }
    function scrollToLatest() {
      if (box) box.scrollTop = box.scrollHeight;
    }
    if (autoScroll) {
      autoScroll.addEventListener('change', function () {
        if (autoScroll.checked) { following = true; scrollToLatest(); }
      });
      scrollToLatest();
    }
    async function refresh() {
      try {
        const res = await fetch('/api/forwards/logs?limit=1000', { credentials: 'same-origin' });
        if (!res.ok) return;
        const data = await res.json();
        const rows = Array.isArray(data.records) ? data.records : [];
        if (!body) return;
        var prevCount = body.childElementCount;
        body.replaceChildren();
        rows.forEach(function (r) {
          const tr = document.createElement('tr');
          // API 字段是 JSON tag 的小写形式
          [r.time, r.ip, r.country, r.listen, r.backend, r.action, r.duration].forEach(function (v, i) {
            const td = document.createElement('td');
            td.textContent = v == null ? '' : String(v);
            if (i === 0) td.className = 'nowrap';
            if (i === 1 || i === 3 || i === 4) td.className = 'mono';
            tr.appendChild(td);
          });
          body.appendChild(tr);
        });
        const counter = document.getElementById('fwdLogCount');
        if (counter) {
          counter.textContent = rows.length + (rows.length >= 1000 ? ' 条（已达上限）' : ' 条');
        }
        // 首次加载或无历史浏览操作时跟随最新；有则保留滚动位置不打断查看
        if ((!autoScroll || autoScroll.checked) && (following || prevCount === 0)) scrollToLatest();
      } catch (e) { /* 静默失败，不影响规则管理 */ }
    }
    refresh();
    setInterval(refresh, 3000);
  }

  window.copyFwdLogs = async function () {
    const result = document.getElementById('fwdCopyResult');
    try {
      const res = await fetch('/api/forwards/logs?limit=1000', { credentials: 'same-origin' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      const rows = Array.isArray(data.records) ? data.records : [];
      const lines = ['时间\t来源IP\t归属地\t监听\t后端\t动作\t耗时'];
      rows.forEach(function (r) {
        lines.push([r.time, r.ip, r.country, r.listen, r.backend, r.action, r.duration]
          .map(function (v) { return v == null ? '' : String(v); }).join('\t'));
      });
      const text = lines.join('\n');
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        // HTTP 页面或非安全上下文下 Clipboard API 不可用，退回 textarea 方案
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        if (!ok) throw new Error('浏览器拒绝复制');
      }
      if (result) {
        result.className = 'save-feedback ok';
        result.textContent = '✓ 已复制 ' + rows.length + ' 条';
        setTimeout(function () { result.textContent = ''; }, 3000);
      }
    } catch (e) {
      if (result) {
        result.className = 'save-feedback err';
        result.textContent = '复制失败：' + String(e);
        setTimeout(function () { result.textContent = ''; }, 4000);
      }
    }
  };

  function setupSectionSaves() {
    document.querySelectorAll('.section-save').forEach(function (btn) {
      btn.addEventListener('click', async function () {
        const panel = btn.closest('.panel');
        const feedback = panel.querySelector('.save-feedback');
        const label = btn.getAttribute('data-label') || '配置';
        const payload = collectSection(panel);
        const original = btn.textContent;
        btn.disabled = true;
        btn.textContent = '保存中…';
        feedback.hidden = true;
        try {
          const res = await fetch('/api/config', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin',
            body: JSON.stringify(payload)
          });
          let data = null;
          try { data = await res.json(); } catch (e) { /* 非 JSON 响应 */ }
          if (!res.ok || !data || !data.ok) {
            const msg = data && data.error ? data.error : ('HTTP ' + res.status);
            showFeedback(feedback, false, label + '保存失败：' + msg);
            return;
          }
          showFeedback(feedback, true, '✓ 已保存');
        } catch (e) {
          showFeedback(feedback, false, label + '保存失败：' + String(e));
        } finally {
          btn.disabled = false;
          btn.textContent = original;
        }
      });
    });
  }

  function collectSection(panel) {
    const payload = {};
    panel.querySelectorAll('[name]').forEach(function (el) {
      const name = el.name;
      if (!name) return;
      if (name === 'web_password') {
        if (el.value !== '') payload[name] = el.value;
        return;
      }
      if (el.type === 'checkbox') {
        payload[name] = el.checked;
      } else if (el.type === 'number') {
        const n = Number(el.value);
        payload[name] = Number.isFinite(n) ? n : 0;
      } else {
        payload[name] = typeof el.value === 'string' ? el.value.trim() : el.value;
      }
    });
    return payload;
  }

  function setupNotifyTest() {
    const btn = document.getElementById('notifyTestBtn');
    const result = document.getElementById('notifyTestResult');
    if (!btn || !result) return;
    btn.addEventListener('click', async function () {
      const panel = btn.closest('.panel');
      const original = btn.textContent;
      btn.disabled = true;
      btn.textContent = '发送中…';
      try {
        // 先保存本面板，保证测试用的是刚填的 Webhook 和密钥
        let res = await fetch('/api/config', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'same-origin',
          body: JSON.stringify(collectSection(panel))
        });
        let data = await res.json().catch(function () { return null; });
        if (!res.ok || !data || !data.ok) throw new Error(data && data.error ? data.error : ('HTTP ' + res.status));
        res = await fetch('/api/notify/test', { method: 'POST', credentials: 'same-origin' });
        data = await res.json().catch(function () { return null; });
        if (!res.ok || !data || !data.ok) throw new Error(data && data.error ? data.error : ('HTTP ' + res.status));
        showFeedback(result, true, '✓ 测试消息已发送');
      } catch (e) {
        showFeedback(result, false, '测试失败：' + String(e));
      } finally {
        btn.disabled = false;
        btn.textContent = original;
      }
    });
  }

  function showFeedback(el, ok, message) {
    el.hidden = false;
    el.className = 'save-feedback ' + (ok ? 'ok' : 'err');
    el.textContent = message;
    clearTimeout(el._hideTimer);
    if (ok) {
      el._hideTimer = setTimeout(function () { el.hidden = true; }, 3000);
    }
  }
})();
