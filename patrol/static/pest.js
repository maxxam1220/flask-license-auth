// A closed record must not fetch its photos from storage.
document.querySelectorAll('[data-pest-photos]').forEach(details => {
  const loadPhotos = () => {
    const template = details.querySelector('template');
    if (details.open && template) {
      template.replaceWith(template.content.cloneNode(true));
      details.removeEventListener('toggle', loadPhotos);
    }
  };
  details.addEventListener('toggle', loadPhotos);
  loadPhotos();
});
