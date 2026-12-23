// Keep filters available without JavaScript. Collapse only on narrow screens.
const toggle = document.querySelector('.filter-toggle');
const filters = document.getElementById('filters');
const compact = window.matchMedia('(max-width: 740px)');

function setExpanded(expanded) {
  filters.hidden = !expanded;
  toggle.setAttribute('aria-expanded', String(expanded));
}

function updateLayout() {
  const editing = filters.contains(document.activeElement) ||
    [...filters.querySelectorAll('input')].some(field => field.value !== field.defaultValue) ||
    [...filters.querySelectorAll('select')].some(field => !field.selectedOptions[0]?.defaultSelected);
  toggle.hidden = !compact.matches;
  setExpanded(!compact.matches || editing || !!document.querySelector('[role="alert"]'));
}

// Keep native date entry, including partially entered values and validation.
for (const field of filters.querySelectorAll('input[type="datetime-local"]')) {
  const syncPlaceholder = () => field.classList.toggle('is-empty', !field.value);
  field.addEventListener('input', syncPlaceholder);
  field.addEventListener('blur', syncPlaceholder);
  window.addEventListener('pageshow', syncPlaceholder);
  syncPlaceholder();
}

toggle.addEventListener('click', () => setExpanded(filters.hidden));
compact.addEventListener('change', updateLayout);
updateLayout();
