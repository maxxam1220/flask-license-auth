(() => {
  "use strict";
  const id = name => document.getElementById(name);
  const editor = id("product-choices");
  if (editor) {
    const kind = id("job-kind");
    const list = id("product-list");
    const add = id("add-product");
    const update = () => {
      editor.hidden = editor.disabled = kind.value !== "semi";
      add.hidden = list.childElementCount >= 12;
      for (const row of list.children) {
        row.querySelector("button").hidden = list.childElementCount === 1;
        for (const input of row.querySelectorAll("input")) input.required = !editor.disabled;
      }
    };
    add.addEventListener("click", () => {
      if (list.childElementCount >= 12) return;
      const row = list.firstElementChild.cloneNode(true);
      for (const input of row.querySelectorAll("input")) input.value = input.defaultValue = "";
      list.append(row);
      update();
      row.querySelector("input").focus();
    });
    list.addEventListener("click", event => {
      if (!event.target.closest("[data-remove]") || list.childElementCount <= 1) return;
      event.target.closest(".product-row").remove();
      update();
    });
    kind.addEventListener("change", update);
    window.addEventListener("pageshow", update);
    update();
  }

  const gross = id("input-kg"), defect = id("defect-kg");
  if (gross && defect) {
    const error = id("kg-error");
    const calculate = () => {
      const invalid = gross.valueAsNumber >= 0 && defect.valueAsNumber > gross.valueAsNumber;
      error.hidden = !invalid;
      defect.setCustomValidity(invalid ? error.textContent : "");
      defect.setAttribute("aria-invalid", String(invalid));
      const ready = gross.validity.valid && defect.validity.valid && gross.valueAsNumber >= 0.001;
      // Compute in grams so a difference like 0.3 - 0.2 displays exactly 0.1.
      const total = Math.round(gross.valueAsNumber * 1000);
      const net = total - Math.round(defect.valueAsNumber * 1000);
      id("net-kg").value = ready ? String(net / 1000) : "—";
      // Match decimal half-up rounding on the report, including exact ties.
      const points = ready ? Number((BigInt(net) * 20000n + BigInt(total)) / (2n * BigInt(total))) : 0;
      id("yield-rate").value = ready ? (points / 100).toFixed(2) + "%" : "—";
    };
    defect.addEventListener("focus", () => {
      if (defect.value === "0") defect.select();
    });
    for (const input of [gross, defect]) input.addEventListener("input", calculate);
    window.addEventListener("pageshow", calculate);
    calculate();
  }

  const lines = id("output-lines");
  const errorLabel = id("output-error");
  function updateLines() {
    let selected = false;
    for (const row of lines.children) {
      const choice = row.querySelector('[name="output_index"]');
      const active = choice.type === "hidden" || choice.checked;
      const group = row.querySelector(".output-amounts");
      group.hidden = !active;
      for (const input of group.querySelectorAll("input")) input.disabled = !active;
      selected ||= active;
    }
    lines.querySelector('[name="output_index"]').setCustomValidity(selected ? "" : errorLabel.textContent);
    if (selected) errorLabel.hidden = true;
  }
  if (lines) {
    lines.addEventListener("change", updateLines);
    lines.addEventListener("invalid", event => {
      if (event.target.name === "output_index") errorLabel.hidden = false;
    }, true);
    window.addEventListener("pageshow", updateLines);
    updateLines();
  }
  const job = id("edit-job");
  const revision = job?.form.elements.expected_options;
  if (revision) {
    const refresh = () => {
      const data = job.selectedOptions[0].dataset;
      if (revision.value === data.revision) return;
      revision.value = data.revision;
      if (!lines) return;
      const choices = JSON.parse(data.choices);
      const multi = choices.length > 1;
      const sample = lines.firstElementChild;
      const rows = choices.map(([name, unit], i) => {
        const row = sample.cloneNode(true);
        const choice = row.querySelector('[name="output_index"]');
        choice.type = multi ? "checkbox" : "hidden";
        choice.value = String(i);
        choice.checked = choice.defaultChecked = false;
        row.querySelector("[data-product]").textContent = name;
        row.querySelector("[data-unit]").textContent = unit;
        for (const field of ["output_quantity", "workers"]) {
          const input = row.querySelector('input[name^="' + field + '"]');
          input.name = multi ? field + "_" + i : field;
          input.value = input.defaultValue = "";
        }
        return row;
      });
      lines.replaceChildren(...rows);
      id("run-outputs").querySelector("[data-multi-hint]").hidden = !multi;
      errorLabel.hidden = true;
      updateLines();
    };
    job.addEventListener("change", refresh);
    window.addEventListener("pageshow", refresh);
    refresh();
  }
})();
