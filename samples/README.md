# Fenceline sample output

Real CISA ICS advisories from the live pipeline, enriched by Claude.

| File | What it is |
|---|---|
| `Fenceline_executive_view_2026-11-20.png` | Dashboard with "Analyst detail" off: the plain-language view |
| `Fenceline_analyst_view_2026-11-20.png` | Dashboard with "Analyst detail" on: CVE, ATT&CK for ICS, exploit maturity, CVSS vs. OT risk, patch status, mitigation |
| `Fenceline_critical_only_2026-11-20.png` | Critical filter applied |
| `Fenceline_advisories_2026-11-22.csv` | The 150 advisories the dashboard held on 22 Nov 2026, as a spreadsheet (a conversion for this sample; Fenceline itself has no CSV export) |
| `advisories_2026-11-22.json` | The same data file the dashboard reads |

ATT&CK for ICS IDs retired in the October 2026 release (such as T0812, T0855 and T0891) are mapped to their replacements by `scripts/update_advisories.py`, so none appear in these files.

Summaries and ratings are AI-generated from CISA's structured advisory data. Always confirm against the CISA advisory before acting.
