(() => {
  "use strict";
  const form = document.querySelector(".production-entry-form");
  if (!form) return;
  const job = document.getElementById("edit-job");
  const rate = document.getElementById("loss-rate");
  const actual = form.elements.actual_quantity;
  const defect = form.elements.defect_quantity;
  const error = document.getElementById("defect-error");
  if (actual && defect && error) {
    defect.setAttribute("aria-describedby", error.id);
    const validate = () => {
      const invalid = actual.valueAsNumber >= 0 && defect.valueAsNumber > actual.valueAsNumber;
      defect.setCustomValidity(invalid ? error.textContent : "");
      defect.setAttribute("aria-invalid", String(invalid));
      error.hidden = !invalid;
    };
    for (const field of [actual, defect]) field.addEventListener("input", validate);
    window.addEventListener("pageshow", validate);
    validate();
  }
  // One tap replaces the default quantity or zero without clearing the value on focus.
  for (const field of [actual, defect, rate]) {
    if (field && !job) field.addEventListener("focus", () => {
      if (field.value === field.defaultValue) field.select();
    });
  }
  if (rate) {
    const validate = () => {
      const invalid = rate.validity.valueMissing || rate.validity.patternMismatch;
      rate.setCustomValidity(invalid ? rate.title : "");
      rate.setAttribute("aria-invalid", String(invalid));
      document.getElementById("loss-example").hidden = invalid;
      document.getElementById("loss-error").hidden = !invalid;
    };
    rate.addEventListener("input", event => {
      // Some mobile decimal keyboards only offer a comma. Keep the submitted form numeric.
      if (event.inputType === "insertText" && event.data === "," && /^[0-9]{1,3},$/.test(rate.value)) {
        rate.value = rate.value.replace(",", ".");
      }
      validate();
    });
    window.addEventListener("pageshow", validate);
    validate();
  }
  if (job) {
    const update = () => {
      const {kind, label} = job.selectedOptions[0].dataset;
      const badge = document.getElementById("edit-kind");
      badge.textContent = label;
      badge.className = "production-kind production-kind-" + kind;
      form.elements.expected_kind.value = kind;
      if (!rate) return;
      const semi = kind === "semi";
      document.getElementById("loss-field").hidden = !semi;
      rate.disabled = !semi;
      if (semi) rate.name = "loss_rate";
      else rate.removeAttribute("name");
      const warning = document.getElementById("loss-warning");
      if (warning) warning.hidden = semi;
    };
    job.addEventListener("change", update);
    window.addEventListener("pageshow", update);
    update();
  }
  // The server still verifies the run revision. Suppress a second tap while
  // navigating, and restore the button on Back or a cancelled navigation.
  const submit = form.querySelector('button[type="submit"]');
  let retryTimer;
  function unlock() {
    clearTimeout(retryTimer);
    submit.disabled = false;
    form.removeAttribute("aria-busy");
  }
  form.addEventListener("submit", event => {
    if (event.defaultPrevented) return;
    if (submit.disabled) {
      event.preventDefault();
      return;
    }
    submit.disabled = true;
    form.setAttribute("aria-busy", "true");
    retryTimer = setTimeout(unlock, 15000);
  });
  window.addEventListener("pageshow", unlock);
})();
