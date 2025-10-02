(function () {
  if (typeof volissam_STATE === 'undefined') return;

  const __ = (window.wp && wp.i18n && wp.i18n.__) ? wp.i18n.__ : (s) => s;

  document.addEventListener('DOMContentLoaded', function () {
    const wrap = document.querySelector('.volissam-wrap');
    if (!wrap) return;

    const CRITICAL_HEADERS = [
      'Content-Security-Policy',
      'X-Content-Type-Options',
      'X-Frame-Options',
      'Strict-Transport-Security'
    ];

    function setFormBusy(form, busy) {
      if (!form) return;
      form.setAttribute('aria-busy', busy ? 'true' : 'false');
      const buttons = form.querySelectorAll('button, input[type="submit"]');
      buttons.forEach((b) => {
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
      let form = wrap.querySelector(`form[data-volissam-action="${action}"]`);
      if (!form) {
        const hidden = wrap.querySelector(`input[name="volissam_action"][value="${action}"]`);
        if (hidden) form = hidden.form || hidden.closest('form');
      }
      if (!form) return;
      setFormBusy(form, true);
    }

    // Désactive selon l’état
    disableFormFor('apply_headers_hsts', volissam_STATE.htaccessHeaders);
    disableFormFor('enable_https_redirect', volissam_STATE.htaccessRedirect || volissam_STATE.phpRedirectOn);
    disableFormFor('activate_wp_ssl', volissam_STATE.wpHttps);
    disableFormFor('fix_mixed', !volissam_STATE.sslValid || volissam_STATE.isLocal || (volissam_STATE.mcf && Number(volissam_STATE.mcf.total) === 0));

    wrap.addEventListener('click', function (e) {
      const btn = e.target.closest('.volissam-confirm');
      if (!btn) return;
      const msg = btn.getAttribute('data-confirm') || __('Are you sure?', 'volixta-ssl-security-headers');
      if (!window.confirm(msg)) {
        e.preventDefault();
        e.stopPropagation();
      }
    });

    wrap.addEventListener('submit', function (e) {
      const form = e.target;
      if (!form || (!form.classList.contains('volissam-actions') && !form.classList.contains('volissam-headers-form'))) return;
      if (form.dataset.submitting === '1') {
        e.preventDefault();
        return;
      }
      form.dataset.submitting = '1';
      setFormBusy(form, true);
    });

    const headersForms = wrap.querySelectorAll('.volissam-headers-form');
    headersForms.forEach((headersForm) => {
      headersForm.addEventListener('change', function (e) {
        const target = e.target;
        if (!target || target.type !== 'checkbox') return;
        const headerCell = target.closest('tr')?.querySelector('td code');
        const headerName = headerCell ? headerCell.textContent : '';
        if (!target.checked && CRITICAL_HEADERS.includes(headerName)) {
          alert(
            __('Disabling a critical header: ', 'volixta-ssl-security-headers') + headerName +
            '\n' +
            __('Proceed only if you fully understand the implications.', 'volixta-ssl-security-headers')
          );
        }
      });
    });
  });
})();