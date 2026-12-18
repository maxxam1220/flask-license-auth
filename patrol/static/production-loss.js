(() => {
  "use strict";
  const job = document.getElementById("edit-job");
  const rate = document.getElementById("loss-rate");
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
    rate.addEventListener("focus", () => {
      if (rate.value === "0") rate.select();
    });
    validate();
  }
  if (job) {
    const update = () => {
      const kind = job.selectedOptions[0].dataset.kind;
      job.form.elements.expected_kind.value = kind;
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
})();
