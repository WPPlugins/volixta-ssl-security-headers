(function () {
  if (typeof VOLISSAM_STATE === 'undefined') return;

  const state = VOLISSAM_STATE;
  const __ = (window.wp && window.wp.i18n && typeof window.wp.i18n.__ === 'function') ? ((text, domain) => window.wp.i18n.__(text, domain)) : ((text) => text);

  function ensureUiLayer() {
    let layer = document.querySelector('[data-volissam-ui-layer]');
    if (layer) return layer;
    layer = document.createElement('div');
    layer.className = 'volissam-ui-layer';
    layer.dataset.volissamUiLayer = '1';
    layer.innerHTML = '<div class="volissam-toast-stack" data-volissam-toast-stack aria-live="polite"></div>' +
      '<div class="volissam-modal-backdrop" data-volissam-modal hidden><div class="volissam-modal" role="dialog" aria-modal="true" aria-labelledby="volissam-modal-title"><button type="button" class="volissam-modal-close" data-volissam-modal-cancel>×</button><div class="volissam-modal-icon">!</div><h3 id="volissam-modal-title"></h3><p data-volissam-modal-message></p><div class="volissam-modal-actions"><button type="button" class="button button-secondary" data-volissam-modal-cancel></button><button type="button" class="button button-primary" data-volissam-modal-confirm></button></div></div></div>';
    layer.querySelector('.volissam-modal-close').setAttribute('aria-label', __('Close', 'volixta-ssl-security-headers'));
    layer.querySelector('.volissam-modal-actions [data-volissam-modal-cancel]').textContent = __('Cancel', 'volixta-ssl-security-headers');
    document.body.appendChild(layer);
    return layer;
  }

  window.volissamToast = function (message, type) {
    if (!message) return;
    const layer = ensureUiLayer();
    const stack = layer.querySelector('[data-volissam-toast-stack]');
    const toast = document.createElement('div');
    toast.className = 'volissam-toast is-' + (type || 'info');
    toast.innerHTML = '<span class="volissam-toast-dot" aria-hidden="true"></span><div></div><button type="button">×</button>';
    toast.querySelector('button').setAttribute('aria-label', __('Dismiss', 'volixta-ssl-security-headers'));
    toast.querySelector('div').textContent = message;
    const close = function () { toast.classList.add('is-leaving'); window.setTimeout(() => toast.remove(), 220); };
    toast.querySelector('button').addEventListener('click', close);
    stack.appendChild(toast);
    window.setTimeout(close, 5200);
  };

  window.volissamOpenConfirm = function (message, onConfirm, options) {
    const layer = ensureUiLayer();
    const backdrop = layer.querySelector('[data-volissam-modal]');
    const modal = backdrop.querySelector('.volissam-modal');
    const text = layer.querySelector('[data-volissam-modal-message]');
    const title = layer.querySelector('#volissam-modal-title');
    const confirm = layer.querySelector('[data-volissam-modal-confirm]');
    const cancelButtons = Array.from(layer.querySelectorAll('[data-volissam-modal-cancel]'));
    const previousFocus = document.activeElement;
    title.textContent = (options && options.title) || __('Confirm action', 'volixta-ssl-security-headers');
    text.textContent = message || __('Are you sure?', 'volixta-ssl-security-headers');
    confirm.textContent = (options && options.confirmLabel) || __('Continue', 'volixta-ssl-security-headers');
    backdrop.hidden = false;
    requestAnimationFrame(() => {
      backdrop.classList.add('is-open');
      confirm.focus();
    });

    const keydown = function (event) {
      if (event.key === 'Escape') {
        event.preventDefault();
        close();
        return;
      }
      if (event.key !== 'Tab') return;
      const focusable = Array.from(modal.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'));
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };

    const close = function () {
      backdrop.removeEventListener('keydown', keydown);
      backdrop.classList.remove('is-open');
      window.setTimeout(() => { backdrop.hidden = true; }, 170);
      confirm.onclick = null;
      cancelButtons.forEach((button) => { button.onclick = null; });
      if (previousFocus && typeof previousFocus.focus === 'function') previousFocus.focus();
    };
    confirm.onclick = function () { close(); if (typeof onConfirm === 'function') onConfirm(); };
    cancelButtons.forEach((button) => { button.onclick = close; });
    backdrop.addEventListener('keydown', keydown);
  };

  document.addEventListener('DOMContentLoaded', function () {
    const wrap = document.querySelector('.volissam-wrap');
    if (!wrap) return;

    const CRITICAL_HEADERS = [
      'Content-Security-Policy',
      'X-Content-Type-Options',
      'X-Frame-Options',
      'Strict-Transport-Security'
    ];

    function setFormBusy(form, busy, submitter) {
      if (!form) return;
      form.setAttribute('aria-busy', busy ? 'true' : 'false');
      const buttons = form.querySelectorAll('button, input[type="submit"]');
      buttons.forEach((b) => {
        // Keep the clicked submit button enabled until the browser serializes it.
        // Its name/value may be required to identify the requested action.
        if (busy && submitter && b === submitter) {
          b.setAttribute('aria-disabled', 'true');
          return;
        }
        if (busy) {
          b.setAttribute('disabled', 'disabled');
          b.setAttribute('aria-disabled', 'true');
        } else {
          b.removeAttribute('disabled');
          b.removeAttribute('aria-disabled');
        }
      });
    }

    function disableFormFor(action, cond) {
      if (!cond) return;
      const forms = Array.from(wrap.querySelectorAll(`form[data-volissam-action="${action}"]`));
      wrap.querySelectorAll(`input[name="volissam_action"][value="${action}"]`).forEach((hidden) => {
        const form = hidden.form || hidden.closest('form');
        if (form && !forms.includes(form)) forms.push(form);
      });
      forms.forEach((form) => {
        if (form.dataset.volissamAllowReapply === '1') return;
        setFormBusy(form, true, null);
      });
    }

    disableFormFor('apply_headers_hsts', state.htaccessHeaders);
    disableFormFor('enable_https_redirect', state.htaccessRedirect || state.phpRedirectOn);
    disableFormFor('activate_wp_ssl', state.wpHttps);

    wrap.addEventListener('click', function (e) {
      const btn = e.target.closest('.volissam-confirm');
      if (!btn) return;
      if (btn.dataset.volissamConfirmed === '1') {
        btn.dataset.volissamConfirmed = '0';
        return;
      }
      e.preventDefault();
      e.stopPropagation();
      const msg = btn.getAttribute('data-confirm') || __('Are you sure?', 'volixta-ssl-security-headers');
      window.volissamOpenConfirm(msg, function () {
        btn.dataset.volissamConfirmed = '1';
        if (btn.form && typeof btn.form.requestSubmit === 'function') btn.form.requestSubmit(btn);
        else btn.click();
      }, { confirmLabel: __('Continue', 'volixta-ssl-security-headers') });
    });


    // Certificate history uses an explicit toggle instead of nested <details>.
    // This keeps it reliable inside the Advanced tools disclosure.
    wrap.addEventListener('click', function (e) {
      const toggle = e.target.closest('[data-volissam-history-toggle]');
      if (!toggle) return;
      const section = toggle.closest('[data-volissam-history]');
      const body = section ? section.querySelector('[data-volissam-history-body]') : null;
      if (!section || !body) return;
      const open = toggle.getAttribute('aria-expanded') === 'true';
      toggle.setAttribute('aria-expanded', open ? 'false' : 'true');
      body.hidden = open;
      section.classList.toggle('is-open', !open);
    });

    // Create the user-controlled .htaccess safety backup, then download it automatically.
    // The normal POST form remains a no-JavaScript fallback.
    wrap.addEventListener('submit', async function (e) {
      const form = e.target;
      if (!form || form.dataset.volissamAutoBackupDownload !== '1') return;

      e.preventDefault();
      if (form.dataset.submitting === '1') return;
      form.dataset.submitting = '1';
      const submitter = e.submitter || form.querySelector('button[type="submit"]');
      setFormBusy(form, true, submitter);

      try {
        const body = new URLSearchParams();
        body.set('action', 'volissam_create_htaccess_safety_backup');
        body.set('nonce', VOLISSAM_STATE.nonce || '');
        const response = await fetch(VOLISSAM_STATE.ajaxUrl || window.ajaxurl, {
          method: 'POST',
          credentials: 'same-origin',
          headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
          body: body.toString()
        });
        const json = await response.json();
        if (!json || !json.success || !json.data || !json.data.download_name) {
          throw new Error((json && json.data && json.data.message) || 'Unable to create the .htaccess safety backup.');
        }

        // Fetch the backup as a Blob through authenticated admin-ajax.php and
        // explicitly control the local filename.
        const downloadBody = new URLSearchParams();
        downloadBody.set('action', 'volissam_download_htaccess_safety_backup');
        downloadBody.set('nonce', VOLISSAM_STATE.nonce || '');
        const downloadResponse = await fetch(VOLISSAM_STATE.ajaxUrl || window.ajaxurl, {
          method: 'POST',
          credentials: 'same-origin',
          headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
          body: downloadBody.toString()
        });
        if (!downloadResponse.ok) {
          throw new Error('The backup was created, but the automatic download could not start. Use Download Backup to retrieve it.');
        }
        const contentType = (downloadResponse.headers.get('content-type') || '').toLowerCase();
        if (contentType.indexOf('text/html') !== -1) {
          throw new Error('The backup was created, but the server returned an HTML page instead of the backup file. Use Download Backup to retrieve it.');
        }
        const blob = await downloadResponse.blob();
        if (!blob || blob.size === 0) {
          throw new Error('The backup was created, but the downloaded file was empty. Use Download Backup to retrieve it.');
        }
        const objectUrl = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = objectUrl;
        link.download = json.data.download_name;
        link.style.display = 'none';
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.setTimeout(function () { URL.revokeObjectURL(objectUrl); }, 2000);

        // Refresh after the Blob has been handed to the browser so Setup immediately
        // shows “Backup ready” without aborting the download request.
        window.setTimeout(function () { window.location.reload(); }, 1200);
      } catch (err) {
        form.dataset.submitting = '0';
        setFormBusy(form, false, null);
        window.volissamToast(err && err.message ? err.message : 'Unable to create the .htaccess safety backup.', 'error');
      }
    });


    // Permanent database cleanup — AJAX-only UX with a safe no-JS POST fallback.
    const dbCleanup = wrap.querySelector('[data-volissam-db-cleanup]');
    if (dbCleanup) {
      const scanForm = dbCleanup.querySelector('.volissam-db-scan-form');
      const cleanupForm = dbCleanup.querySelector('.volissam-db-cleanup-form');
      const scanBtn = dbCleanup.querySelector('[data-db-scan]');
      const scanLabel = dbCleanup.querySelector('[data-db-scan-label]');
      const cleanupBtn = dbCleanup.querySelector('[data-db-cleanup]');
      const confirmBackup = dbCleanup.querySelector('[data-db-backup-confirm]');
      const cleanupPanel = dbCleanup.querySelector('[data-db-cleanup-panel]');
      const counts = dbCleanup.querySelector('[data-db-counts]');
      const feedback = dbCleanup.querySelector('[data-db-feedback]');
      const statusTitle = dbCleanup.querySelector('[data-db-status-title]');
      const statusCopy = dbCleanup.querySelector('[data-db-status-copy]');
      const scanTs = dbCleanup.querySelector('[data-db-scan-ts]');
      const expectedTotal = dbCleanup.querySelector('[data-db-expected-total]');

      function setDbFeedback(message, type) {
        if (!feedback) return;
        feedback.textContent = message || '';
        feedback.className = 'volissam-db-cleanup-feedback' + (type ? ' is-' + type : '');
        feedback.hidden = !message;
      }

      function renderDbScan(scan, message) {
        scan = scan || {posts: 0, postmeta: 0, options: 0, total: 0, ts: 0};
        const total = Number(scan.total || 0);
        ['posts', 'postmeta', 'options'].forEach(function (key) {
          const node = dbCleanup.querySelector('[data-db-count="' + key + '"]');
          if (node) node.textContent = String(Number(scan[key] || 0));
        });
        if (counts) counts.hidden = total <= 0;
        if (cleanupPanel) cleanupPanel.hidden = total <= 0;
        if (scanTs) scanTs.value = String(Number(scan.ts || 0));
        if (expectedTotal) expectedTotal.value = String(total);
        if (scanLabel) scanLabel.textContent = 'Scan Again';
        if (confirmBackup) confirmBackup.checked = false;
        if (cleanupBtn) {
          cleanupBtn.disabled = true;
          cleanupBtn.setAttribute('aria-disabled', 'true');
        }

        if (statusTitle) statusTitle.textContent = total > 0
          ? (total === 1 ? '1 entry needs review' : total + ' entries need review')
          : 'Database clean';
        if (statusCopy) statusCopy.textContent = total > 0
          ? 'Review the matching database entries below before permanent cleanup.'
          : 'No relevant internal HTTP URLs were found.';
        if (message) setDbFeedback(message, total > 0 ? 'warning' : 'success');

        state.mcf = scan;
      }

      async function dbAjax(action, extra) {
        const body = new URLSearchParams();
        body.set('action', action);
        body.set('nonce', VOLISSAM_STATE.nonce || '');
        Object.keys(extra || {}).forEach(function (key) { body.set(key, extra[key]); });

        const response = await fetch(VOLISSAM_STATE.ajaxUrl || window.ajaxurl, {
          method: 'POST',
          credentials: 'same-origin',
          headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
          body: body.toString()
        });

        let json = null;
        try { json = await response.json(); } catch (err) {}
        if (!json || !json.success) {
          const error = new Error((json && json.data && json.data.message) || 'Database cleanup request failed.');
          error.payload = json && json.data ? json.data : null;
          throw error;
        }
        return json.data || {};
      }

      if (confirmBackup && cleanupBtn) {
        const syncCleanupButton = function () {
          const enabled = !!confirmBackup.checked && !state.isLocal && !!state.sslValid;
          cleanupBtn.disabled = !enabled;
          cleanupBtn.setAttribute('aria-disabled', enabled ? 'false' : 'true');
        };
        confirmBackup.addEventListener('change', syncCleanupButton);
        syncCleanupButton();
      }

      if (scanForm) {
        scanForm.addEventListener('submit', async function (e) {
          e.preventDefault();
          e.stopImmediatePropagation();
          if (scanForm.dataset.submitting === '1') return;
          scanForm.dataset.submitting = '1';
          setFormBusy(scanForm, true, e.submitter || scanBtn);
          setDbFeedback('Scanning stored WordPress URLs…', 'working');
          try {
            const payload = await dbAjax('volissam_mcf_db_scan');
            renderDbScan(payload.scan || {}, payload.message || '');
          } catch (err) {
            setDbFeedback(err.message || 'Unable to scan stored URLs.', 'error');
          } finally {
            scanForm.dataset.submitting = '0';
            setFormBusy(scanForm, false, null);
          }
        });
      }

      if (cleanupForm) {
        cleanupForm.addEventListener('submit', async function (e) {
          e.preventDefault();
          e.stopImmediatePropagation();
          if (!confirmBackup || !confirmBackup.checked) {
            setDbFeedback('Confirm that you have a recent database backup before permanent cleanup.', 'error');
            return;
          }
          if (cleanupForm.dataset.volissamConfirmed !== '1') {
            window.volissamOpenConfirm('Permanently replace the reviewed internal HTTP URLs with HTTPS? Make sure your database backup is ready to restore.', function () {
              cleanupForm.dataset.volissamConfirmed = '1';
              if (typeof cleanupForm.requestSubmit === 'function') cleanupForm.requestSubmit(cleanupBtn);
            }, { confirmLabel: 'Clean database' });
            return;
          }
          cleanupForm.dataset.volissamConfirmed = '0';
          if (cleanupForm.dataset.submitting === '1') return;

          cleanupForm.dataset.submitting = '1';
          setFormBusy(cleanupForm, true, e.submitter || cleanupBtn);
          setDbFeedback('Verifying the scan again before making changes…', 'working');

          try {
            const payload = await dbAjax('volissam_mcf_db_cleanup', {
              backup_confirmed: '1',
              scan_ts: scanTs ? scanTs.value : '0',
              expected_total: expectedTotal ? expectedTotal.value : '0'
            });
            renderDbScan(payload.scan || {}, payload.message || '');
          } catch (err) {
            if (err.payload && err.payload.scan) {
              renderDbScan(err.payload.scan, '');
            }
            setDbFeedback(err.message || 'Permanent cleanup was not completed.', 'error');
          } finally {
            cleanupForm.dataset.submitting = '0';
            setFormBusy(cleanupForm, false, null);
          }
        });
      }
    }

    wrap.addEventListener('submit', function (e) {
      const form = e.target;
      if (!form || (
        !form.classList.contains('volissam-actions') &&
        !form.classList.contains('volissam-headers-form') &&
        !form.classList.contains('volissam-acme-form')
      )) return;

      if (form.dataset.submitting === '1') {
        e.preventDefault();
        return;
      }
      form.dataset.submitting = '1';
      setFormBusy(form, true, e.submitter || null);
    });

    const headersForms = wrap.querySelectorAll('.volissam-headers-form');
    headersForms.forEach((headersForm) => {
      const unsavedState = headersForm.querySelector('[data-volissam-unsaved-state]');
      const markUnsaved = function () {
        if (!unsavedState) return;
        unsavedState.textContent = __('Unsaved changes', 'volixta-ssl-security-headers');
        unsavedState.classList.add('is-unsaved');
      };
      headersForm.addEventListener('input', markUnsaved);
      headersForm.addEventListener('change', function (e) {
        markUnsaved();
        const target = e.target;
        if (!target || target.type !== 'checkbox') return;
        const row = target.closest('.volissam-header-editor-row');
        const headerCell = row ? row.querySelector('.volissam-header-editor-label code') : null;
        const headerName = headerCell ? headerCell.textContent : '';
        if (!target.checked && CRITICAL_HEADERS.includes(headerName)) {
          window.volissamToast(__('Critical header disabled: ', 'volixta-ssl-security-headers') + headerName + '. ' + __('Review the implications before applying this configuration.', 'volixta-ssl-security-headers'), 'warning');
        }
      });
    });
  });
})();

(function () {
  document.addEventListener('DOMContentLoaded', function () {
    const wrap = document.querySelector('.volissam-wrap');
    if (!wrap) return;

    const tabs = Array.from(wrap.querySelectorAll('[data-volissam-tab]'));
    const views = Array.from(wrap.querySelectorAll('[data-volissam-view]'));
    if (!tabs.length || !views.length) return;

    const available = new Set(views.map((view) => view.dataset.volissamView));
    const storageKey = 'volixta_ssl_active_tab';

    tabs.forEach((tab) => {
      const key = tab.dataset.volissamTab;
      if (!available.has(key)) {
        tab.disabled = true;
        tab.setAttribute('aria-disabled', 'true');
      }
    });

    function activate(key, remember) {
      if (!available.has(key)) key = 'setup';
      tabs.forEach((tab) => {
        const active = tab.dataset.volissamTab === key && !tab.disabled;
        tab.classList.toggle('is-active', active);
        tab.setAttribute('aria-selected', active ? 'true' : 'false');
        tab.tabIndex = active ? 0 : -1;
      });
      views.forEach((view) => {
        const active = view.dataset.volissamView === key;
        view.hidden = !active;
        view.classList.toggle('is-active', active);
      });
      if (remember) {
        try { window.sessionStorage.setItem(storageKey, key); } catch (e) {}
      }
      const activeView = views.find((view) => view.dataset.volissamView === key);
      if (activeView) activeView.dispatchEvent(new CustomEvent('volissam:tabshown', { bubbles: true }));
    }

    let initial = 'setup';
    try {
      const stored = window.sessionStorage.getItem(storageKey);
      if (stored && available.has(stored)) initial = stored;
    } catch (e) {}

    const hashParts = window.location.hash.replace('#', '').split('/').filter(Boolean);
    const hashMain = hashParts[0] || '';
    if (hashMain && available.has(hashMain)) initial = hashMain;
    activate(initial, false);

    tabs.forEach((tab, index) => {
      tab.addEventListener('click', function () {
        if (tab.disabled) return;
        activate(tab.dataset.volissamTab, true);
      });
      tab.addEventListener('keydown', function (event) {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        const enabled = tabs.filter((item) => !item.disabled);
        const current = enabled.indexOf(tab);
        let next = current;
        if (event.key === 'ArrowRight') next = (current + 1) % enabled.length;
        if (event.key === 'ArrowLeft') next = (current - 1 + enabled.length) % enabled.length;
        if (event.key === 'Home') next = 0;
        if (event.key === 'End') next = enabled.length - 1;
        enabled[next].focus();
        activate(enabled[next].dataset.volissamTab, true);
      });
    });
  });
})();


(function () {
  document.addEventListener('DOMContentLoaded', function () {
    const wrap = document.querySelector('.volissam-wrap');
    if (!wrap) return;

    const tabs = Array.from(wrap.querySelectorAll('[data-volissam-subtab]'));
    const panes = Array.from(wrap.querySelectorAll('[data-volissam-subview]'));
    if (!tabs.length || !panes.length) return;

    const available = new Set(panes.map((pane) => pane.dataset.volissamSubview));
    const storageKey = 'volixta_ssl_active_subtab';

    tabs.forEach((tab) => {
      const key = tab.dataset.volissamSubtab;
      if (!available.has(key)) {
        tab.disabled = true;
        tab.setAttribute('aria-disabled', 'true');
      }
    });

    function activateSubtab(key, remember) {
      if (!available.has(key)) key = available.has('setup') ? 'setup' : Array.from(available)[0];
      tabs.forEach((tab) => {
        const active = tab.dataset.volissamSubtab === key && !tab.disabled;
        tab.classList.toggle('is-active', active);
        tab.setAttribute('aria-selected', active ? 'true' : 'false');
        tab.tabIndex = active ? 0 : -1;
      });
      panes.forEach((pane) => {
        const active = pane.dataset.volissamSubview === key;
        pane.hidden = !active;
        pane.classList.toggle('is-active', active);
      });
      if (remember) {
        try { window.sessionStorage.setItem(storageKey, key); } catch (e) {}
      }
    }

    let initial = available.has('setup') ? 'setup' : Array.from(available)[0];
    try {
      const stored = window.sessionStorage.getItem(storageKey);
      if (stored && available.has(stored)) initial = stored;
    } catch (e) {}
    const hashParts = window.location.hash.replace('#', '').split('/').filter(Boolean);
    if (hashParts[0] === 'ssl' && hashParts[1] && available.has(hashParts[1])) initial = hashParts[1];

    activateSubtab(initial, false);

    tabs.forEach((tab) => {
      tab.addEventListener('click', function () {
        if (!tab.disabled) activateSubtab(tab.dataset.volissamSubtab, true);
      });
    });
  });
})();


(function () {
  document.addEventListener('DOMContentLoaded', function () {
    const wrap = document.querySelector('.volissam-wrap');
    if (!wrap) return;

    wrap.addEventListener('click', function (event) {
      const jump = event.target.closest('[data-volissam-jump]');
      if (!jump) return;
      event.preventDefault();

      const mainKey = jump.dataset.volissamJump;
      const subKey = jump.dataset.volissamJumpSub || '';
      const targetKey = jump.dataset.volissamJumpTarget || '';
      const securityCategoryKey = jump.dataset.volissamJumpSecurityCategory || '';
      const openDetailsKey = jump.dataset.volissamOpenDetails || '';
      const mainTab = wrap.querySelector(`[data-volissam-tab="${mainKey}"]`);
      if (mainTab && !mainTab.disabled) mainTab.click();

      window.setTimeout(function () {
        if (subKey) {
          const subTab = wrap.querySelector(`[data-volissam-subtab="${subKey}"]`);
          if (subTab && !subTab.disabled) subTab.click();
        }

        if (securityCategoryKey) {
          const categoryTab = wrap.querySelector(`[data-volissam-security-category="${securityCategoryKey}"]`);
          if (categoryTab && !categoryTab.disabled) categoryTab.click();
        }

        if (openDetailsKey) {
          const details = wrap.querySelector(`details[data-volissam-details-key="${openDetailsKey}"]`);
          if (details) details.open = true;
        }

        if (targetKey) {
          window.setTimeout(function () {
            const target = wrap.querySelector(`[data-volissam-scroll-target="${targetKey}"]`) || document.getElementById(targetKey);
            if (!target) return;
            try {
              target.scrollIntoView({ behavior: 'smooth', block: 'start' });
            } catch (err) {
              target.scrollIntoView();
            }

            target.classList.remove('volissam-jump-highlight');
            void target.offsetWidth;
            target.classList.add('volissam-jump-highlight');
            window.setTimeout(function () {
              target.classList.remove('volissam-jump-highlight');
            }, 2600);
          }, 80);
        }
      }, 0);
    });
  });
})();

(function () {
  document.addEventListener('DOMContentLoaded', function () {
    const wrap = document.querySelector('.volissam-wrap');
    if (!wrap) return;
    const tabs = Array.from(wrap.querySelectorAll('[data-volissam-security-tab]'));
    const views = Array.from(wrap.querySelectorAll('[data-volissam-security-view]'));
    if (!tabs.length || !views.length) return;
    const storageKey = 'volixta_ssl_security_subtab';

    function activate(key, remember) {
      if (!views.some((v) => v.dataset.volissamSecurityView === key)) key = 'recommended';
      tabs.forEach((tab) => {
        const active = tab.dataset.volissamSecurityTab === key;
        tab.classList.toggle('is-active', active);
        tab.setAttribute('aria-selected', active ? 'true' : 'false');
        tab.tabIndex = active ? 0 : -1;
      });
      views.forEach((view) => {
        const active = view.dataset.volissamSecurityView === key;
        view.hidden = !active;
        view.classList.toggle('is-active', active);
      });
      if (remember) {
        try { window.sessionStorage.setItem(storageKey, key); } catch (e) {}
      }
    }

    let initial = 'recommended';
    try {
      const stored = window.sessionStorage.getItem(storageKey);
      if (stored) initial = stored;
    } catch (e) {}
    activate(initial, false);

    tabs.forEach((tab) => tab.addEventListener('click', () => activate(tab.dataset.volissamSecurityTab, true)));
    tabs.forEach((tab) => tab.addEventListener('keydown', function (event) {
      if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
      event.preventDefault();
      const current = tabs.indexOf(tab);
      let next = current;
      if (event.key === 'ArrowRight') next = (current + 1) % tabs.length;
      if (event.key === 'ArrowLeft') next = (current - 1 + tabs.length) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;
      tabs[next].focus();
      activate(tabs[next].dataset.volissamSecurityTab, true);
    }));
    wrap.querySelectorAll('[data-volissam-security-open]').forEach((button) => {
      button.addEventListener('click', () => activate(button.dataset.volissamSecurityOpen, true));
    });
  });
})();

(function () {
  document.addEventListener('DOMContentLoaded', function () {
    const selector = document.querySelector('[data-volissam-panel-selector]');
    const configNode = document.querySelector('[data-volissam-panel-config]');
    if (!selector || !configNode) return;

    let configs = {};
    try { configs = JSON.parse(configNode.dataset.volissamPanelConfig || '{}') || {}; } catch (e) { configs = {}; }
    const choices = Array.from(document.querySelectorAll('[data-volissam-panel-choice]'));
    const endpoint = document.querySelector('[data-volissam-panel-endpoint]');
    const username = document.querySelector('[data-volissam-panel-username]');
    const secret = document.querySelector('[data-volissam-panel-secret]');
    const clear = document.querySelector('[data-volissam-panel-clear]');
    const endpointHelp = document.querySelector('[data-volissam-panel-endpoint-help]');
    const usernameLabel = document.querySelector('[data-volissam-panel-username-label]');
    const secretLabel = document.querySelector('[data-volissam-panel-secret-label]');
    const savedWrap = document.querySelector('[data-volissam-panel-secret-saved]');
    const savedText = document.querySelector('[data-volissam-panel-saved-text]');
    const clearWrap = document.querySelector('[data-volissam-panel-clear-wrap]');
    const clearText = document.querySelector('[data-volissam-panel-clear-text]');

    function syncPanelFields() {
      const value = selector.value;
      const c = configs[value] || configs.cpanel || {};
      choices.forEach((choice) => {
        const active = choice.dataset.volissamPanelChoice === value;
        choice.classList.toggle('is-active', active);
        choice.setAttribute('aria-checked', active ? 'true' : 'false');
      });
      if (endpoint) {
        endpoint.name = c.endpointName || '';
        endpoint.value = c.endpoint || '';
        endpoint.placeholder = c.endpointPlaceholder || '';
      }
      if (username) {
        username.name = c.usernameName || '';
        username.value = c.username || '';
      }
      if (secret) {
        secret.name = c.secretName || '';
        secret.value = '';
        secret.placeholder = c.secretPlaceholder || '';
      }
      if (clear) {
        clear.name = c.clearName || '';
        clear.checked = false;
      }
      if (endpointHelp) endpointHelp.textContent = c.endpointHelp || '';
      if (usernameLabel) usernameLabel.textContent = c.usernameLabel || 'Username';
      if (secretLabel) secretLabel.textContent = c.secretLabel || 'Secret';
      if (savedText) savedText.textContent = c.savedText || '';
      if (clearText) clearText.textContent = c.clearText || '';
      if (savedWrap) savedWrap.hidden = !c.secretSet;
      if (clearWrap) clearWrap.hidden = !c.secretSet;
    }

    choices.forEach((choice) => {
      choice.addEventListener('click', () => {
        selector.value = choice.dataset.volissamPanelChoice || 'cpanel';
        syncPanelFields();
      });
    });
    syncPanelFields();
  });
})();

/* 1.8.2 — Let’s Encrypt request loading state */
(function () {
  document.addEventListener('DOMContentLoaded', function () {
    const form = document.querySelector('.volissam-acme-guided-form');
    if (!form) return;
    form.addEventListener('submit', function (e) {
      const submitter = e.submitter || document.activeElement;
      if (!submitter || submitter.name !== 'volissam_action' || submitter.value !== 'issue_acme_certificate') return;
      const loading = form.querySelector('[data-volissam-acme-loading]');
      if (!loading) return;
      loading.hidden = false;
      loading.classList.add('is-active');
      form.classList.add('is-requesting-certificate');
      form.setAttribute('aria-busy', 'true');
      // Preserve the requested action in a hidden field before disabling the
      // clicked submitter. Disabled submit buttons are not serialized by the browser.
      let actionField = form.querySelector('input[data-volissam-acme-submit-action]');
      if (!actionField) {
        actionField = document.createElement('input');
        actionField.type = 'hidden';
        actionField.name = 'volissam_action';
        actionField.dataset.volissamAcmeSubmitAction = '1';
        form.appendChild(actionField);
      }
      actionField.value = 'issue_acme_certificate';

      const buttons = form.querySelectorAll('button, input[type="submit"]');
      buttons.forEach((button) => {
        if (button === submitter) {
          button.setAttribute('aria-disabled', 'true');
          button.classList.add('is-loading');
          const label = button.querySelector('span[data-volissam-request-label]');
          if (label) label.textContent = 'Requesting certificate…';
        }
        button.disabled = true;
      });
      window.setTimeout(() => {
        try { loading.scrollIntoView({behavior: 'smooth', block: 'nearest'}); } catch (err) {}
      }, 40);
    });
  });
})();

/* 1.4.1 — Progressive Deep Mixed Content Scan */
(function () {
  document.addEventListener('DOMContentLoaded', function () {
    if (typeof VOLISSAM_STATE === 'undefined') return;
    const root = document.querySelector('[data-volissam-deep-scan]');
    if (!root) return;

    const startBtn = root.querySelector('[data-deep-start]');
    const resetBtn = root.querySelector('[data-deep-reset]');
    const startLabel = root.querySelector('[data-deep-start-label]');
    const progressWrap = root.querySelector('[data-deep-progress-wrap]');
    const message = root.querySelector('[data-deep-message]');
    const percent = root.querySelector('[data-deep-percent]');
    const bar = root.querySelector('[data-deep-bar]');
    const results = root.querySelector('[data-deep-results]');
    let running = false;

    function el(tag, cls, text) {
      const node = document.createElement(tag);
      if (cls) node.className = cls;
      if (typeof text === 'string') node.textContent = text;
      return node;
    }

    function renderResults(state) {
      if (!results) return;
      results.innerHTML = '';
      if (!state || state.status !== 'complete') {
        results.hidden = true;
        return;
      }
      results.hidden = false;
      const stats = state.stats || {};
      const issues = Array.isArray(state.issues) ? state.issues : [];

      const summary = el('div', 'volissam-deep-summary');
      [
        ['pages', 'Pages checked', stats.pages_checked || 0],
        ['resources', 'Resources checked', stats.resources_checked || 0],
        ['code', 'CSS / JS checked', stats.cssjs_checked || 0],
        ['issues', 'Issues found', issues.length]
      ].forEach(function (row) {
        const card = el('div', 'volissam-deep-stat');
        const icon = document.createElement('span');
        icon.className = 'volissam-deep-stat-icon is-' + row[0];
        icon.setAttribute('aria-hidden', 'true');
        const paths = {
          pages: '<svg viewBox="0 0 24 24"><path d="M6 2h8l4 4v16H6V2Zm8 2.5V8h3.5L14 4.5ZM8 11v2h8v-2H8Zm0 4v2h8v-2H8Z"/></svg>',
          resources: '<svg viewBox="0 0 24 24"><path d="M12 2 3 7v10l9 5 9-5V7l-9-5Zm0 2.3L18.7 8 12 11.7 5.3 8 12 4.3ZM5 9.7l6 3.3v6.4l-6-3.3V9.7Zm8 9.7V13l6-3.3v6.4l-6 3.3Z"/></svg>',
          code: '<svg viewBox="0 0 24 24"><path d="m8.7 16.6-4.6-4.6 4.6-4.6L7.3 6 1.4 12l5.9 6 1.4-1.4Zm6.6 0 4.6-4.6-4.6-4.6L16.7 6l5.9 6-5.9 6-1.4-1.4ZM10.2 20 14 4h-2.1L8.1 20h2.1Z"/></svg>',
          issues: '<svg viewBox="0 0 24 24"><path d="M12 3 1.8 21h20.4L12 3Zm0 4.2L18.8 19H5.2L12 7.2ZM11 10v5h2v-5h-2Zm0 6.5v2h2v-2h-2Z"/></svg>'
        };
        icon.innerHTML = paths[row[0]] || '';
        const copy = el('div', 'volissam-deep-stat-copy');
        copy.appendChild(el('span', '', row[1]));
        copy.appendChild(el('strong', '', String(row[2])));
        card.appendChild(icon);
        card.appendChild(copy);
        summary.appendChild(card);
      });
      results.appendChild(summary);

      if (!issues.length) {
        const clean = el('div', 'volissam-deep-empty');
        clean.appendChild(el('strong', '', 'No mixed-content issues found'));
        clean.appendChild(el('p', '', 'The scanned public pages and WordPress content did not expose insecure HTTP resources that require attention.'));
        results.appendChild(clean);
        return;
      }

      const heading = el('div', 'volissam-deep-results-title');
      heading.appendChild(el('strong', '', issues.length + (issues.length === 1 ? ' issue needs review' : ' issues need review')));
      heading.appendChild(el('span', '', 'Upgradeable resources can usually use HTTPS. Blocked resources need replacement, removal or a different provider.'));
      results.appendChild(heading);

      const list = el('div', 'volissam-deep-issue-list');
      issues.forEach(function (issue) {
        const item = el('article', 'volissam-deep-issue ' + (issue.https_available ? 'is-upgradeable' : 'is-blocked'));
        const top = el('div', 'volissam-deep-issue-top');
        const badgeText = issue.fix && issue.fix.kind === 'repair_relative' ? 'Malformed relative URL' : (issue.https_available ? 'HTTPS available' : 'HTTPS unavailable');
        const badge = el('span', 'volissam-deep-badge', badgeText);
        top.appendChild(badge);
        top.appendChild(el('span', 'volissam-deep-source-type', (issue.source_type || 'source').replace('_', ' ')));
        item.appendChild(top);
        const code = el('code', 'volissam-deep-url', issue.url || '');
        item.appendChild(code);
        if (issue.source) {
          const source = el('div', 'volissam-deep-source');
          source.appendChild(el('span', '', 'Found in'));
          if (issue.edit_url) {
            const a = el('a', '', issue.source);
            a.href = issue.edit_url;
            a.target = '_blank';
            a.rel = 'noopener noreferrer';
            source.appendChild(a);
          } else {
            source.appendChild(el('strong', '', issue.source));
          }
          item.appendChild(source);
        }
        if (issue.https_available && issue.https_url) {
          const target = el('div', 'volissam-deep-source');
          target.appendChild(el('span', '', 'Secure version'));
          target.appendChild(el('code', '', issue.https_url));
          item.appendChild(target);
        }
        const actions = el('div', 'volissam-deep-issue-actions');
        if (issue.fix && issue.fix.fixable && issue.key) {
          const fixBtn = el('button', 'button button-primary', issue.fix.label || 'Fix issue');
          fixBtn.type = 'button';
          fixBtn.dataset.deepFix = issue.key;
          actions.appendChild(fixBtn);
          let fixHint = 'Applies the safest fix Volixta can verify for this source.';
          if (issue.fix.kind === 'repair_relative') fixHint = 'Repairs the malformed relative path in this local CSS/JS file.';
          if (issue.fix.kind === 'upgrade_https') fixHint = 'Replaces the HTTP URL with the HTTPS version Volixta verified.';
          if (issue.fix.kind === 'localize_media') fixHint = 'Downloads a safe copy into the WordPress Media Library and replaces this reference with the local HTTPS URL.';
          if ((issue.source || '').indexOf('/plugins/') !== -1 || (issue.source || '').indexOf('wp-content/plugins/') !== -1) fixHint += ' A future plugin update may overwrite direct file edits.';
          actions.appendChild(el('span', 'volissam-deep-fix-hint', fixHint));
        } else if (!issue.https_available) {
          actions.appendChild(el('span', 'volissam-deep-fix-hint', 'Automatic replacement is not safe for this resource. Replace or remove it manually.'));
        }
        if (issue.key) {
          const ignoreBtn = el('button', 'button button-secondary', 'Ignore');
          ignoreBtn.type = 'button';
          ignoreBtn.dataset.deepIgnore = issue.key;
          actions.appendChild(ignoreBtn);
        }
        item.appendChild(actions);
        list.appendChild(item);
      });
      results.appendChild(list);
    }

    function update(state) {
      if (!state) return;
      if (progressWrap) progressWrap.hidden = state.status === 'idle';
      if (resetBtn) resetBtn.hidden = state.status === 'idle';
      if (message) message.textContent = state.message || '';
      const pct = Math.max(0, Math.min(100, Number(state.progress || 0)));
      if (percent) percent.textContent = pct + '%';
      if (bar) bar.style.width = pct + '%';
      if (startBtn) {
        startBtn.disabled = state.status === 'running';
        const label = startLabel || startBtn.querySelector('[data-deep-start-label]');
        if (label) label.textContent = state.status === 'complete' ? 'Run Deep Scan Again' : (state.status === 'running' ? 'Scanning…' : 'Start Deep Scan');
      }
      renderResults(state);
    }

    async function ajax(action, extra) {
      const body = new URLSearchParams();
      body.set('action', action);
      body.set('nonce', VOLISSAM_STATE.nonce || '');
      if (extra) Object.keys(extra).forEach(function (key) { body.set(key, extra[key]); });
      const response = await fetch(VOLISSAM_STATE.ajaxUrl || window.ajaxurl, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
        body: body.toString()
      });
      const json = await response.json();
      if (!json || !json.success) throw new Error((json && json.data && json.data.message) || 'Deep scan request failed.');
      return json.data;
    }

    async function tickLoop(initial) {
      if (running) return;
      running = true;
      let state = initial;
      try {
        while (state && state.status === 'running') {
          update(state);
          state = await ajax('volissam_mcf_deep_tick');
          await new Promise(function (resolve) { setTimeout(resolve, 120); });
        }
        update(state);
      } catch (err) {
        if (message) message.textContent = err.message || 'Deep scan stopped unexpectedly.';
        if (startBtn) startBtn.disabled = false;
      } finally {
        running = false;
      }
    }

    if (startBtn) startBtn.addEventListener('click', async function () {
      if (running) return;
      startBtn.disabled = true;
      try {
        const state = await ajax('volissam_mcf_deep_start');
        update(state);
        tickLoop(state);
      } catch (err) {
        startBtn.disabled = false;
        if (message) message.textContent = err.message || 'Unable to start the scan.';
      }
    });


    if (results) results.addEventListener('click', async function (event) {
      const fixBtn = event.target.closest('[data-deep-fix]');
      const ignoreBtn = event.target.closest('[data-deep-ignore]');
      const btn = fixBtn || ignoreBtn;
      if (!btn || running) return;
      const key = fixBtn ? (fixBtn.dataset.deepFix || '') : (ignoreBtn.dataset.deepIgnore || '');
      if (!key) return;
      const original = btn.textContent;
      btn.disabled = true;
      btn.textContent = fixBtn ? 'Fixing…' : 'Ignoring…';
      try {
        const payload = await ajax(fixBtn ? 'volissam_mcf_deep_fix_issue' : 'volissam_mcf_deep_ignore_issue', {issue_key: key});
        update(payload.state || {});
        if (message && payload.message) message.textContent = payload.message;
      } catch (err) {
        if (message) message.textContent = err && err.message ? err.message : (fixBtn ? 'Could not fix the issue.' : 'Could not ignore the issue.');
        btn.disabled = false;
        btn.textContent = original;
      }
    });

    if (resetBtn) resetBtn.addEventListener('click', async function () {
      if (running) return;
      if (resetBtn.dataset.volissamConfirmed !== '1') {
        window.volissamOpenConfirm('Clear the saved Deep Scan results?', function () { resetBtn.dataset.volissamConfirmed = '1'; resetBtn.click(); }, { confirmLabel: 'Clear results' });
        return;
      }
      resetBtn.dataset.volissamConfirmed = '0';
      try { update(await ajax('volissam_mcf_deep_reset')); } catch (err) { if (message) message.textContent = err.message; }
    });

    const initial = VOLISSAM_STATE.mcfDeep || null;
    update(initial);
    if (initial && initial.status === 'running') tickLoop(initial);
  });
})();


/* 1.11.10 — live Let’s Encrypt rate-limit countdown */
(function () {
  document.addEventListener('DOMContentLoaded', function () {
    const box = document.querySelector('[data-volissam-acme-rate-limit]');
    if (!box) return;

    const retryUntil = Number.parseInt(box.dataset.retryUntil || '0', 10);
    const serverNow = Number.parseInt(box.dataset.serverNow || '0', 10);
    if (!Number.isFinite(retryUntil) || retryUntil <= 0 || !Number.isFinite(serverNow) || serverNow <= 0) return;
    // Base the countdown on the server's clock, not the visitor's device clock.
    // Network/render time can only make the UI unlock slightly later, never earlier.
    const deadlineMs = Date.now() + Math.max(0, retryUntil - serverNow) * 1000;

    const title = box.querySelector('[data-volissam-rate-limit-title]');
    const message = box.querySelector('[data-volissam-rate-limit-message]');
    const countdown = box.querySelector('[data-volissam-rate-limit-countdown]');
    const requestButton = box.querySelector('[data-volissam-rate-limit-request]');
    let timer = null;

    const formatRemaining = function (seconds) {
      const days = Math.floor(seconds / 86400);
      const hours = Math.floor((seconds % 86400) / 3600);
      const minutes = Math.floor((seconds % 3600) / 60);
      const secs = seconds % 60;
      const parts = [];
      if (days > 0) parts.push(days + 'd');
      if (hours > 0 || days > 0) parts.push(hours + 'h');
      if (minutes > 0 || hours > 0 || days > 0) parts.push(minutes + 'm');
      parts.push(secs + 's');
      return parts.join(' ');
    };

    const unlock = function () {
      if (timer) window.clearInterval(timer);
      box.classList.add('is-rate-limit-expired');
      if (title) title.textContent = box.dataset.readyTitle || 'Certificate requests available again';
      if (message) message.textContent = box.dataset.readyMessage || 'The Let’s Encrypt retry time has passed. You can request a certificate again.';
      if (countdown) countdown.hidden = true;
      if (!requestButton) return;

      requestButton.disabled = false;
      requestButton.removeAttribute('aria-disabled');
      requestButton.type = 'submit';
      requestButton.name = 'volissam_action';
      requestButton.value = 'issue_acme_certificate';
      requestButton.classList.add('volissam-confirm');
      requestButton.dataset.confirm = box.dataset.requestConfirm || '';
      requestButton.textContent = box.dataset.requestLabel || 'Request Certificate';
    };

    const tick = function () {
      const remaining = Math.ceil((deadlineMs - Date.now()) / 1000);
      if (remaining <= 0) {
        unlock();
        return;
      }
      if (countdown) {
        countdown.hidden = false;
        countdown.textContent = (box.dataset.countdownPrefix || 'Available again in') + ' ' + formatRemaining(remaining);
      }
    };

    tick();
    timer = window.setInterval(tick, 1000);
  });
})();


/* 1.11.16 — explicit AJAX frontend mixed-content check */
(function () {
  document.addEventListener('DOMContentLoaded', function () {
    const stateBox = document.querySelector('[data-volissam-mcf-frontend-state]');
    if (!stateBox) return;
    const __ = (window.wp && window.wp.i18n && typeof window.wp.i18n.__ === 'function') ? ((text, domain) => window.wp.i18n.__(text, domain)) : function (text) { return text; };
    const flow = document.querySelector('[data-volissam-mcf-flow]');
    const frontendLabel = flow ? flow.querySelector('[data-volissam-mcf-frontend-label]') : null;
    const fixerLabel = flow ? flow.querySelector('[data-volissam-mcf-fixer-label]') : null;

    const icons = {
      search: '<svg viewBox="0 0 24 24"><path d="M10 4a6 6 0 1 0 3.9 10.56L19.34 20 21 18.34l-5.44-5.44A6 6 0 0 0 10 4Zm0 2a4 4 0 1 1 0 8 4 4 0 0 1 0-8Z"/></svg>',
      check: '<svg viewBox="0 0 24 24"><path d="m9.4 16.6-4-4L4 14l5.4 5.4L20 8.8l-1.4-1.4-9.2 9.2Z"/></svg>',
      info: '<svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20Zm1 15h-2v-2h2v2Zm0-4h-2V7h2v6Z"/></svg>',
      shield: '<svg viewBox="0 0 24 24"><path d="M12 2 4 5v6c0 5.1 3.4 9.7 8 11 4.6-1.3 8-5.9 8-11V5l-8-3Zm-1 13.2-3-3 1.4-1.4 1.6 1.6 4-4 1.4 1.4-5.4 5.4Z"/></svg>'
    };

    function checkButton(label, primary) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'button ' + (primary ? 'button-primary' : 'button-secondary');
      button.setAttribute('data-volissam-mcf-frontend-check', '');
      button.textContent = label;
      return button;
    }

    function stateNode(kind, iconName, title, text, label, allowFixer) {
      const wrap = document.createElement('div');
      wrap.className = 'volissam-mixed-state ' + kind;
      const icon = document.createElement('span');
      icon.className = 'volissam-mixed-state-icon';
      icon.setAttribute('aria-hidden', 'true');
      icon.innerHTML = icons[iconName] || icons.info;
      const main = document.createElement('div');
      main.className = 'volissam-mixed-state-main';
      const heading = document.createElement('h3'); heading.textContent = title;
      const copy = document.createElement('p'); copy.textContent = text;
      const actions = document.createElement('div'); actions.className = 'volissam-actions';

      if (allowFixer) {
        const form = document.createElement('form');
        form.method = 'post';
        form.dataset.volissamAction = 'enable_live_mixed_fixer';
        const nonce = document.createElement('input'); nonce.type = 'hidden'; nonce.name = 'volissam_nonce'; nonce.value = VOLISSAM_STATE.nonce || '';
        const action = document.createElement('input'); action.type = 'hidden'; action.name = 'volissam_action'; action.value = 'enable_live_mixed_fixer';
        const enable = document.createElement('button'); enable.type = 'submit'; enable.className = 'button button-primary volissam-confirm'; enable.textContent = __('Enable Live Fixer', 'volixta-ssl-security-headers');
        form.append(nonce, action, enable); actions.appendChild(form);
      }
      actions.appendChild(checkButton(label, false));
      main.append(heading, copy, actions); wrap.append(icon, main);
      return wrap;
    }

    async function runCheck(button) {
      const original = button.textContent;
      button.disabled = true;
      button.textContent = __('Checking…', 'volixta-ssl-security-headers');
      button.setAttribute('aria-busy', 'true');

      const body = new URLSearchParams();
      body.set('action', 'volissam_mcf_frontend_check');
      body.set('nonce', VOLISSAM_STATE.nonce || '');

      try {
        const response = await fetch(VOLISSAM_STATE.ajaxUrl || window.ajaxurl, {
          method: 'POST', credentials: 'same-origin',
          headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
          body: body.toString()
        });
        const json = await response.json();
        if (!json || !json.success) throw new Error((json && json.data && json.data.message) || __('Frontend check failed.', 'volixta-ssl-security-headers'));
        const result = json.data || {};
        const remaining = Math.max(0, parseInt(result.remaining || 0, 10) || 0);
        let node;
        if (result.status === 'mixed') {
          const noun = remaining === 1 ? __(' insecure resource reference was found', 'volixta-ssl-security-headers') : __(' insecure resource references were found', 'volixta-ssl-security-headers');
          node = stateNode('is-warning', 'shield', __('Mixed content detected on the frontend', 'volixta-ssl-security-headers'), remaining + noun + __(' in the rendered homepage. Enable Live Fixer to protect rendered pages without changing the database.', 'volixta-ssl-security-headers'), __('Check Frontend Again', 'volixta-ssl-security-headers'), true);
          if (frontendLabel) frontendLabel.textContent = __('Detected', 'volixta-ssl-security-headers');
          if (fixerLabel) fixerLabel.textContent = __('Recommended', 'volixta-ssl-security-headers');
        } else if (result.status === 'clean') {
          node = stateNode('is-success', 'check', __('No mixed content detected', 'volixta-ssl-security-headers'), __('The rendered homepage is currently loading without obvious HTTP resources. Live Fixer is not required.', 'volixta-ssl-security-headers'), __('Check Frontend Again', 'volixta-ssl-security-headers'), false);
          if (frontendLabel) frontendLabel.textContent = __('Clean', 'volixta-ssl-security-headers');
          if (fixerLabel) fixerLabel.textContent = __('If needed', 'volixta-ssl-security-headers');
        } else if (result.status === 'https_inactive') {
          node = stateNode('is-neutral', 'info', __('HTTPS is not active yet', 'volixta-ssl-security-headers'), __('Mixed content only applies to HTTPS pages. Activate HTTPS before checking the rendered frontend.', 'volixta-ssl-security-headers'), __('Check Frontend Again', 'volixta-ssl-security-headers'), false);
          if (frontendLabel) frontendLabel.textContent = __('Check first', 'volixta-ssl-security-headers');
          if (fixerLabel) fixerLabel.textContent = __('If needed', 'volixta-ssl-security-headers');
        } else {
          node = stateNode('is-neutral', 'search', __('Frontend verification needs attention', 'volixta-ssl-security-headers'), __('Volixta could not verify the rendered homepage from the server. This can happen when loopback requests are restricted by the hosting environment.', 'volixta-ssl-security-headers'), __('Check Frontend Again', 'volixta-ssl-security-headers'), false);
          if (frontendLabel) frontendLabel.textContent = __('Check first', 'volixta-ssl-security-headers');
          if (fixerLabel) fixerLabel.textContent = __('If needed', 'volixta-ssl-security-headers');
        }
        stateBox.replaceChildren(node);
      } catch (error) {
        stateBox.replaceChildren(stateNode('is-warning', 'info', __('Frontend check failed', 'volixta-ssl-security-headers'), error.message || __('The frontend check could not be completed.', 'volixta-ssl-security-headers'), __('Try Again', 'volixta-ssl-security-headers'), false));
      } finally {
        if (button.isConnected) {
          button.disabled = false;
          button.textContent = original;
          button.removeAttribute('aria-busy');
        }
      }
    }

    stateBox.addEventListener('click', function (event) {
      const button = event.target.closest('[data-volissam-mcf-frontend-check]');
      if (!button || !stateBox.contains(button)) return;
      event.preventDefault();
      runCheck(button);
    });
  });
})();


(function () {
  document.addEventListener('DOMContentLoaded', function () {
    const wrap = document.querySelector('.volissam-wrap');
    if (!wrap) return;
    const tabs = Array.from(wrap.querySelectorAll('[data-volissam-security-category]'));
    const views = Array.from(wrap.querySelectorAll('[data-volissam-security-category-view]'));
    if (!tabs.length || !views.length) return;
    const storageKey = 'volixta_ssl_security_category';

    function activate(key, remember) {
      if (!views.some((view) => view.dataset.volissamSecurityCategoryView === key)) key = 'headers';
      tabs.forEach((tab) => {
        const active = tab.dataset.volissamSecurityCategory === key;
        tab.classList.toggle('is-active', active);
        tab.setAttribute('aria-selected', active ? 'true' : 'false');
        tab.tabIndex = active ? 0 : -1;
      });
      views.forEach((view) => {
        const active = view.dataset.volissamSecurityCategoryView === key;
        view.hidden = !active;
        view.classList.toggle('is-active', active);
      });
      if (remember) {
        try { window.sessionStorage.setItem(storageKey, key); } catch (e) {}
      }
    }

    let initial = 'headers';
    try {
      const stored = window.sessionStorage.getItem(storageKey);
      if (stored) initial = stored;
    } catch (e) {}
    const hashParts = window.location.hash.replace('#', '').split('/').filter(Boolean);
    if (hashParts[0] === 'security' && hashParts[1] && views.some((view) => view.dataset.volissamSecurityCategoryView === hashParts[1])) initial = hashParts[1];
    activate(initial, false);
    tabs.forEach((tab) => tab.addEventListener('click', () => activate(tab.dataset.volissamSecurityCategory, true)));
    tabs.forEach((tab) => tab.addEventListener('keydown', function (event) {
      if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
      event.preventDefault();
      const current = tabs.indexOf(tab);
      let next = current;
      if (event.key === 'ArrowRight') next = (current + 1) % tabs.length;
      if (event.key === 'ArrowLeft') next = (current - 1 + tabs.length) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;
      tabs[next].focus();
      activate(tabs[next].dataset.volissamSecurityCategory, true);
    }));
  });
})();


(function () {
  const __ = (window.wp && window.wp.i18n && typeof window.wp.i18n.__ === 'function') ? ((text, domain) => window.wp.i18n.__(text, domain)) : ((text) => text);
  document.addEventListener('DOMContentLoaded', function () {
    const form = document.querySelector('.volissam-browser-security-form[data-volissam-action="save_browser_security"]');
    const safety = document.querySelector('[data-volissam-wpconfig-safety]');
    if (!form || !safety) return;

    const checkbox = form.querySelector('input[name="secure_cookies"]');
    const downloadButton = safety.querySelector('[data-volissam-download-wpconfig]');
    if (!checkbox) return;

    let backupRecent = form.dataset.volissamWpconfigBackupRecent === '1';
    const wasEnabled = form.dataset.volissamCookieEnabled === '1';
    const persistentManaged = form.dataset.volissamWpconfigManaged === '1';
    const persistentPossible = form.dataset.volissamWpconfigPersistentPossible === '1';

    function highlightSafety() {
      safety.classList.remove('is-required-attention');
      void safety.offsetWidth;
      safety.classList.add('is-required-attention');
      safety.scrollIntoView({behavior: 'smooth', block: 'center'});
      window.setTimeout(function () {
        if (downloadButton) downloadButton.focus({preventScroll: true});
      }, 450);
    }

    if (downloadButton) {
      downloadButton.closest('form')?.addEventListener('submit', function () {
        // The server still validates the transient. This only keeps the current UI
        // in sync after the browser starts the direct file download.
        backupRecent = true;
        form.dataset.volissamWpconfigBackupRecent = '1';
        safety.classList.remove('is-required-attention');
      });
    }

    form.addEventListener('submit', function (event) {
      const wantsEnabled = checkbox.checked;
      const isChanging = wantsEnabled !== wasEnabled;
      if (!isChanging) return;

      const needsBackup = wantsEnabled ? persistentPossible : persistentManaged;
      if (!needsBackup || backupRecent) return;

      event.preventDefault();
      highlightSafety();
      window.volissamToast(wantsEnabled ? __('Download your wp-config.php Backup first.', 'volixta-ssl-security-headers') : __('Download a fresh wp-config.php Backup first.', 'volixta-ssl-security-headers'), 'warning');
    });
  });
})();

/* 1.4.11 — Notification-safe ACME interactions */
(function () {
  const __ = (window.wp && window.wp.i18n && typeof window.wp.i18n.__ === 'function') ? ((text, domain) => window.wp.i18n.__(text, domain)) : ((text) => text);
  document.addEventListener('DOMContentLoaded', function () {
    if (typeof VOLISSAM_STATE === 'undefined') return;
    const wrap = document.querySelector('.volissam-wrap');
    if (!wrap) return;

    const ajax = async function (action, extra) {
      const body = new URLSearchParams();
      body.set('action', action);
      body.set('nonce', VOLISSAM_STATE.nonce || '');
      Object.keys(extra || {}).forEach((key) => body.set(key, extra[key]));
      const controller = typeof window.AbortController === 'function' ? new window.AbortController() : null;
      const timeoutId = controller ? window.setTimeout(() => controller.abort(), 45000) : 0;
      try {
        const response = await fetch(VOLISSAM_STATE.ajaxUrl || window.ajaxurl, {
          method: 'POST',
          credentials: 'same-origin',
          headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
          body: body.toString(),
          signal: controller ? controller.signal : undefined
        });
        let json = null;
        try { json = await response.json(); } catch (e) {}
        if (!json || !json.success) throw new Error((json && json.data && json.data.message) || __('Request failed.', 'volixta-ssl-security-headers'));
        return json.data || {};
      } catch (error) {
        if (error && error.name === 'AbortError') {
          throw new Error(__('The request timed out. Please try again.', 'volixta-ssl-security-headers'));
        }
        throw error;
      } finally {
        if (timeoutId) window.clearTimeout(timeoutId);
      }
    };

    // Transform server flash feedback into the same lightweight SaaS notification language.
    const notice = wrap.querySelector('.volissam-action-notice');
    if (notice) {
      const text = notice.querySelector('p');
      if (text && text.textContent.trim()) {
        let type = 'info';
        if (notice.classList.contains('notice-success')) type = 'success';
        if (notice.classList.contains('notice-error')) type = 'error';
        if (notice.classList.contains('notice-warning')) type = 'warning';
        window.setTimeout(() => window.volissamToast(text.textContent.trim(), type), 180);
      }
    }

    // Let’s Encrypt validation method UI.
    const challengeMode = wrap.querySelector('[data-volissam-challenge-mode]');
    if (challengeMode) {
      const dnsOnly = Array.from(wrap.querySelectorAll('[data-volissam-dns-only]'));
      const helpHttp = wrap.querySelector('[data-challenge-help-http]');
      const helpDns = wrap.querySelector('[data-challenge-help-dns]');
      const renew = wrap.querySelector('input[name="acme_auto_renew"]');
      const requestLabel = wrap.querySelector('[data-volissam-request-label]');
      function syncChallengeMode() {
        const dns = challengeMode.value === 'dns-01';
        dnsOnly.forEach((node) => { node.hidden = !dns; });
        if (helpHttp) helpHttp.hidden = dns;
        if (helpDns) helpDns.hidden = !dns;
        if (renew) {
          renew.disabled = dns;
          renew.closest('.volissam-check-row')?.classList.toggle('is-disabled', dns);
          if (dns) renew.checked = false;
        }
        if (requestLabel) requestLabel.textContent = dns ? __('Create DNS Challenge', 'volixta-ssl-security-headers') : (VOLISSAM_STATE.acmeMeta && VOLISSAM_STATE.acmeMeta.last_success ? __('Renew Certificate', 'volixta-ssl-security-headers') : __('Request Certificate', 'volixta-ssl-security-headers'));
      }
      challengeMode.addEventListener('change', syncChallengeMode);
      syncChallengeMode();
    }

    // DNS challenge copy + propagation check.
    const dnsCard = wrap.querySelector('[data-volissam-dns-challenge]');
    if (dnsCard) {
      dnsCard.addEventListener('click', async function (event) {
        const copy = event.target.closest('[data-copy-target]');
        if (copy) {
          const row = copy.closest('.volissam-dns-record');
          if (!row) return;
          const values = Array.from(row.querySelectorAll('[data-copy-value]'));
          const node = copy.dataset.copyTarget === 'name' ? values[0] : values[1];
          if (!node) return;
          try {
            await navigator.clipboard.writeText(node.textContent || '');
            window.volissamToast(__('Copied to clipboard.', 'volixta-ssl-security-headers'), 'success');
          } catch (e) {
            window.volissamToast(__('Clipboard access is unavailable. Select and copy the value manually.', 'volixta-ssl-security-headers'), 'warning');
          }
          return;
        }

        const check = event.target.closest('[data-volissam-check-dns]');
        if (!check) return;
        check.disabled = true;
        const original = check.innerHTML;
        check.innerHTML = '<span class="dashicons dashicons-update volissam-spin" aria-hidden="true"></span>' + __('Checking DNS…', 'volixta-ssl-security-headers');
        try {
          const payload = await ajax('volissam_check_dns_records');
          const records = Array.isArray(payload.records) ? payload.records : [];
          records.forEach(function (record, index) {
            const row = dnsCard.querySelector('[data-dns-record="' + index + '"]');
            if (!row) return;
            row.classList.toggle('is-ready', !!record.found);
            const status = row.querySelector('[data-dns-record-status]');
            if (status) status.textContent = record.found ? __('TXT record detected', 'volixta-ssl-security-headers') : __('TXT record not visible yet', 'volixta-ssl-security-headers');
          });
          const overall = dnsCard.querySelector('[data-dns-overall-status]');
          if (overall) {
            overall.textContent = payload.ready ? __('DNS ready', 'volixta-ssl-security-headers') : __('Waiting for DNS', 'volixta-ssl-security-headers');
            overall.classList.toggle('is-good', !!payload.ready);
            overall.classList.toggle('is-warn', !payload.ready);
          }
          const complete = dnsCard.querySelector('[data-volissam-complete-dns]');
          if (complete) {
            complete.disabled = !payload.ready;
            complete.setAttribute('aria-disabled', payload.ready ? 'false' : 'true');
          }
          window.volissamToast(payload.ready ? __('All required TXT records are visible.', 'volixta-ssl-security-headers') : __('DNS is not fully propagated yet.', 'volixta-ssl-security-headers'), payload.ready ? 'success' : 'warning');
        } catch (err) {
          window.volissamToast(err.message || __('DNS check failed.', 'volixta-ssl-security-headers'), 'error');
        } finally {
          check.disabled = false;
          check.innerHTML = original;
        }
      });
    }
  });
})();
