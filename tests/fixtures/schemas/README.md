# Vendored JSON schemas

Used by the unit tests to validate Sentinel's SARIF and CycloneDX output offline.

| File | Source |
|---|---|
| `sarif-schema-2.1.0.json` | https://raw.githubusercontent.com/oasis-tcs/sarif-spec/123e95847b13fbdd4cbe2120fa5e33355d4a042b/Schemata/sarif-schema-2.1.0.json |
| `bom-1.6.schema.json` | https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/bom-1.6.schema.json (tag `1.6`) |
| `spdx.schema.json` | https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/spdx.schema.json (tag `1.6`) |
| `jsf-0.82.schema.json` | https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/jsf-0.82.schema.json (tag `1.6`) |

The CycloneDX files reference each other by `$id` (`http://cyclonedx.org/schema/...`); register all three in a `referencing.Registry` before validating.
