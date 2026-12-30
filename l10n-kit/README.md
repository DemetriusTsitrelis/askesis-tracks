# Track localization kit

Working files for translating a track's prose into a `localizations.<locale>` overlay.
Nothing here is shipped; the finished overlay is merged into `tracks/<id>/track.json`.

- `make_template.py <track.json>` prints the English template: every translatable string in overlay shape.
- `sap-c03.en.json` is that template for SAP-C03.
- `kit.py split | join | check` splits the template into one chunk per lab, joins translated chunks, and checks a translation against the template (same keys and list lengths, no empty strings, code tokens preserved).
