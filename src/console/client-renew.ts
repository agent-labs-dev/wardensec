// The form starts at the safest shared duration. The server independently checks each choice at review.
export const RENEW_JS = `(function (doc) {
  var form = doc.querySelector('[data-bulk-renew] form');
  if (!form) return;
  var boxes = Array.from(form.querySelectorAll('[name="renew_seq"]'));
  var days = form.querySelector('[name="days"]');
  var limit = Number(form.dataset.selectionLimit);
  var edited = false;
  function update() {
    var selected = boxes.filter(function (box) { return box.checked; });
    var available = selected.length ? selected : boxes;
    var cap = Math.min.apply(null, available.map(function (box) { return Number(box.dataset.maxDays); }));
    days.max = String(cap);
    if (!edited || Number(days.value) > cap) days.value = String(edited ? cap : Math.min(30, cap));
    boxes.forEach(function (box) { box.disabled = !box.checked && selected.length >= limit; });
  }
  days.addEventListener('input', function () { edited = true; });
  boxes.forEach(function (box) { box.addEventListener('change', update); });
  update();
})(document);
`;
