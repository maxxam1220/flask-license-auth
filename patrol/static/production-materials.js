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

  const output = id("output-index");
  const showUnit = () => {
    id("product-unit").textContent = output.selectedOptions[0]?.dataset.unit || "";
  };
  if (output) {
    output.addEventListener("change", showUnit);
    window.addEventListener("pageshow", showUnit);
    showUnit();
  }
  const job = id("edit-job");
  const revision = job?.form.elements.expected_options;
  if (revision) {
    const refresh = () => {
      const data = job.selectedOptions[0].dataset;
      if (revision.value === data.revision) return;
      revision.value = data.revision;
      if (!output) return;
      const choices = JSON.parse(data.choices);
      output.length = 1;
      output.options[0].hidden = choices.length === 1;
      choices.forEach(([name, unit], i) => {
        const option = new Option(name + " / " + unit, String(i));
        option.dataset.unit = unit;
        output.add(option);
      });
      output.selectedIndex = choices.length === 1 ? 1 : 0;
      showUnit();
    };
    job.addEventListener("change", refresh);
    window.addEventListener("pageshow", refresh);
    refresh();
  }
})();
