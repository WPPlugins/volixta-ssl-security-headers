(function () {
  'use strict';

  var alerts = document.querySelector('[data-volissam-setup-alerts]');
  var emailRow = document.querySelector('[data-volissam-setup-alert-email-row]');
  var email = emailRow ? emailRow.querySelector('input[type="email"]') : null;

  function syncAlerts() {
    if (!alerts || !emailRow || !email) return;
    var enabled = !!alerts.checked;
    email.required = enabled;
    email.disabled = !enabled;
    emailRow.classList.toggle('is-disabled', !enabled);
  }

  if (alerts && emailRow && email) {
    alerts.addEventListener('change', syncAlerts);
    syncAlerts();
  }

  var headerModes = document.querySelectorAll('[data-volissam-header-mode]');
  var recommendedPreview = document.querySelector('[data-volissam-recommended-preview]');
  var manualHeaders = document.querySelector('[data-volissam-manual-headers]');
  var headerForm = document.querySelector('[data-volissam-header-form]');

  function selectedHeaderMode() {
    var checked = document.querySelector('[data-volissam-header-mode]:checked');
    return checked ? checked.value : '';
  }

  function syncHeaderMode() {
    var mode = selectedHeaderMode();
    if (recommendedPreview) recommendedPreview.hidden = mode !== 'recommended';
    if (manualHeaders) manualHeaders.hidden = mode !== 'manual';
  }

  Array.prototype.forEach.call(headerModes, function (radio) {
    radio.addEventListener('change', syncHeaderMode);
  });
  syncHeaderMode();

  var manualToggles = document.querySelectorAll('[data-volissam-manual-header]');
  Array.prototype.forEach.call(manualToggles, function (toggle) {
    var row = toggle.closest('.volissam-setup-header-row');
    var value = row ? row.querySelector('[data-volissam-manual-value]') : null;

    function syncManualValue() {
      if (!value) return;
      value.disabled = !toggle.checked;
      row.classList.toggle('is-enabled', !!toggle.checked);
    }

    toggle.addEventListener('change', syncManualValue);
    syncManualValue();
  });

  if (headerForm) {
    headerForm.addEventListener('submit', function (event) {
      if (selectedHeaderMode() !== 'manual') return;
      var enabled = headerForm.querySelectorAll('[data-volissam-manual-header]:checked');
      if (enabled.length) return;
      event.preventDefault();
      if (manualHeaders) manualHeaders.hidden = false;
      var first = headerForm.querySelector('[data-volissam-manual-header]');
      if (first) first.focus();
      window.alert('Choose at least one security header in Manual mode.');
    });
  }

  var challengeRadios = document.querySelectorAll('input[name="acme_challenge_mode"]');
  var wildcardRow = document.querySelector('[data-volissam-wildcard-row]');
  var autoRenew = document.querySelector('input[name="acme_auto_renew"]');

  function syncChallengeMode() {
    var checked = document.querySelector('input[name="acme_challenge_mode"]:checked');
    var dns = !!checked && checked.value === 'dns-01';
    if (wildcardRow) {
      wildcardRow.hidden = !dns;
      var wildcard = wildcardRow.querySelector('input[type="checkbox"]');
      if (wildcard && !dns) wildcard.checked = false;
    }
    if (autoRenew) {
      autoRenew.disabled = dns;
      if (dns) autoRenew.checked = false;
      var card = autoRenew.closest('.volissam-setup-check-card');
      if (card) card.classList.toggle('is-disabled', dns);
    }
  }

  Array.prototype.forEach.call(challengeRadios, function (radio) {
    radio.addEventListener('change', syncChallengeMode);
  });
  syncChallengeMode();

  var hostingForm = document.querySelector('[data-volissam-hosting-form]');
  var hostingPanelSelect = hostingForm ? hostingForm.querySelector('[data-volissam-hosting-panel-select]') : null;

  function syncHostingPanel() {
    if (!hostingForm || !hostingPanelSelect) return;
    var selected = hostingPanelSelect.value;
    var groups = hostingForm.querySelectorAll('[data-volissam-hosting-panel]');
    Array.prototype.forEach.call(groups, function (group) {
      var active = group.getAttribute('data-volissam-hosting-panel') === selected;
      group.hidden = !active;
      var fields = group.querySelectorAll('input, select, textarea');
      Array.prototype.forEach.call(fields, function (field) {
        field.disabled = !active;
        if (!active) {
          field.required = false;
          return;
        }
        if (field.type === 'password') {
          var hasStoredSecret = field.getAttribute('data-volissam-secret-stored') === '1';
          field.required = !hasStoredSecret;
        } else {
          field.required = true;
        }
      });
    });
  }

  if (hostingForm && hostingPanelSelect) {
    hostingPanelSelect.addEventListener('change', syncHostingPanel);
    syncHostingPanel();
  }

  // Immediate navigation feedback. WordPress POST/redirect steps can take long
  // enough that users otherwise wonder whether Continue/Previous registered.
  var navigationFeedback = document.querySelector('[data-volissam-navigation-feedback]');
  var navigationRegion = document.querySelector('[data-volissam-navigation-region]');
  var wizardShell = document.querySelector('.volissam-setup-shell');
  var navigationMessage = navigationFeedback ? navigationFeedback.querySelector('[data-volissam-navigation-message]') : null;
  var navigationBusy = false;

  function navigationLabel(name) {
    if (!navigationFeedback) return '';
    return navigationFeedback.getAttribute('data-label-' + name) || navigationFeedback.getAttribute('data-label-working') || 'Please wait…';
  }

  function setTriggerLoading(trigger, message) {
    if (!trigger) return;
    var width = trigger.getBoundingClientRect ? Math.ceil(trigger.getBoundingClientRect().width) : 0;
    if (width > 0) trigger.style.minWidth = width + 'px';
    if (!trigger.hasAttribute('data-volissam-original-label')) {
      trigger.setAttribute('data-volissam-original-label', trigger.textContent.trim());
    }
    trigger.textContent = message;
    trigger.classList.add('is-loading');
    trigger.setAttribute('aria-disabled', 'true');
  }

  function beginNavigation(trigger, message) {
    if (navigationBusy) return;
    navigationBusy = true;
    document.body.classList.add('volissam-setup-is-loading');
    if (navigationRegion) navigationRegion.setAttribute('aria-busy', 'true');

    var displayMessage = message || navigationLabel('working');
    setTriggerLoading(trigger, displayMessage);

    if (navigationFeedback) {
      if (navigationMessage) navigationMessage.textContent = displayMessage;
      navigationFeedback.hidden = false;
      // Force the initial display state to be committed before the active
      // transition so the feedback is visible even on fast redirects.
      navigationFeedback.offsetWidth;
      navigationFeedback.classList.add('is-active');
    }
  }

  function resetNavigationFeedback() {
    navigationBusy = false;
    document.body.classList.remove('volissam-setup-is-loading');
    if (navigationRegion) navigationRegion.removeAttribute('aria-busy');
    if (navigationFeedback) {
      navigationFeedback.classList.remove('is-active');
      navigationFeedback.hidden = true;
    }
    var triggers = document.querySelectorAll('[data-volissam-original-label]');
    Array.prototype.forEach.call(triggers, function (trigger) {
      trigger.textContent = trigger.getAttribute('data-volissam-original-label') || trigger.textContent;
      trigger.removeAttribute('data-volissam-original-label');
      trigger.classList.remove('is-loading');
      trigger.removeAttribute('aria-disabled');
      trigger.style.minWidth = '';
    });
  }

  function formLoadingLabel(form, submitter) {
    var actionField = form.querySelector('input[name="volissam_setup_action"]');
    var choiceField = form.querySelector('input[name="volissam_setup_choice"]');
    var action = actionField ? actionField.value : '';
    var choice = choiceField ? choiceField.value : '';

    if (action === 'skip' || (submitter && submitter.classList.contains('volissam-setup-skip'))) return navigationLabel('exiting');
    if (choice === 'install_certificate') return navigationLabel('installing');
    if (choice === 'recheck_certificate' || choice === 'complete_dns') return navigationLabel('checking');
    if (choice === 'save_hosting_connection') return navigationLabel('saving');
    if (submitter && submitter.classList.contains('volissam-setup-primary')) return navigationLabel('continuing');
    return navigationLabel('working');
  }

  if (wizardShell) {
    // Delay real form submission very slightly so the loading state paints
    // before PHP begins processing the next wizard step. Native validation and
    // existing form handlers still run first.
    document.addEventListener('submit', function (event) {
      var form = event.target;
      if (!form || !wizardShell.contains(form) || event.defaultPrevented) return;
      if (form.getAttribute('data-volissam-navigation-submit') === '1') return;

      var downloadAction = form.querySelector('input[name="volissam_setup_action"][value="download_certificate"]');
      if (downloadAction) return;

      var submitter = event.submitter || (document.activeElement && document.activeElement.form === form ? document.activeElement : null);
      var message = formLoadingLabel(form, submitter);

      event.preventDefault();
      form.setAttribute('data-volissam-navigation-submit', '1');
      beginNavigation(submitter, message);

      window.setTimeout(function () {
        if (typeof form.requestSubmit === 'function') {
          if (submitter && submitter.form === form) form.requestSubmit(submitter);
          else form.requestSubmit();
        } else {
          form.submit();
        }
      }, 70);
    });

    // Previous is a normal link, so delay navigation just enough to visibly
    // acknowledge the click. Modifier-clicks keep their normal browser behavior.
    wizardShell.addEventListener('click', function (event) {
      if (navigationBusy) {
        var busyControl = event.target.closest('a, button');
        if (busyControl && wizardShell.contains(busyControl)) event.preventDefault();
        return;
      }

      if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      var link = event.target.closest('a.volissam-setup-previous');
      if (!link || link.target === '_blank') return;

      event.preventDefault();
      beginNavigation(link, navigationLabel('back'));
      window.setTimeout(function () {
        window.location.assign(link.href);
      }, 70);
    });
  }

  // A page restored from the browser back/forward cache must not keep the old
  // disabled-looking loading state.
  window.addEventListener('pageshow', function (event) {
    if (event.persisted) resetNavigationFeedback();
  });

})();
