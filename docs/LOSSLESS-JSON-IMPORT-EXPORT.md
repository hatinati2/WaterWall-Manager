# Lossless WaterWall JSON import and export

The Tunnel Builder's full WaterWall config editor supports importing and
exporting a complete config JSON file without reformatting the document.

## Import

- Select **Import config JSON** in the full config editor.
- The file must be at most 5 MiB, decode as UTF-8 JSON, have an object root,
  and contain a `nodes` array.
- The importer parses a temporary copy only to check those structural
  prerequisites. It stores the original decoded text in the editor; it does
  not serialize the parsed object back to JSON.
- If the file is too large, malformed, or has the wrong root shape, the
  current editor draft is left unchanged and an accessible error is shown.

## Export

- Select **Export config JSON** in the full config editor.
- Export is enabled only when the current draft parses as a JSON object with a
  `nodes` array.
- The download contains the editor text itself, not a pretty-printed or
  re-serialized representation. Its name is `waterwall-config.json`.

This preserves JSON text details such as whitespace, key order, numeric
lexical notation, and a UTF-8 BOM across import and export. The raw file
bytes are decoded with a strict UTF-8 `TextDecoder` configured to retain the
BOM character; invalid UTF-8 and other encodings are rejected. JSON comments
and trailing commas are invalid and are not accepted.

## Validation boundary

Import and export do not imply that a config is valid for WaterWall. After
importing, use **Validate graph** to run the Manager's documented schema and
graph checks. Those checks are not a substitute for validating against the
exact installed WaterWall binary. This feature does not save to a server,
change a WaterWall node, deploy a config, or execute a WaterWall process.

The pair-request editor is separate; these controls apply to the complete
WaterWall config editor only.

## Automated coverage

Playwright browser tests verify that:
- a config containing unusual spacing, key ordering and Unicode text exports
  byte-for-byte identically as UTF-8 text;
- importing that same file restores the exact editor text; and
- a malformed import reports an error without replacing the existing draft.
