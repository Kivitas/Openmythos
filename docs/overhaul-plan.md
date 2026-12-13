# Openmythos overhaul plan

| Phase | Work | Completion check |
| --- | --- | --- |
| 1. Establish the baseline | Inventory the desktop, scanner, reports, provider settings, and recurrent model. Run the existing tests and scanner benchmark on the starting revision. | Compare the final work against the same tests and benchmark. |
| 2. Improve detection and AI review | Detect more exposed credentials and insecure cookie settings. Mask credential evidence. Select model inputs by severity, evidence strength, and category diversity. Add OpenRouter and refresh hosted model recommendations. | Exercise positive cases, safe placeholders, prompt redaction, provider settings, and the public OpenRouter catalog. |
| 3. Improve the product workflows | Make scanning static-first. Improve finding review, model selection, scan cancellation, exports, and command-line use. Harden local checkpoints, tokenization, and cached generation. | Test complete and cancelled scans, all report types, clean JSON output, offline model inference, and the lightweight Linux desktop build. |
| 4. Verify and publish | Update the setup and architecture guides. Add automated checks for the static, desktop, and CPU model code. Commit the integration on a dedicated GitHub branch. | Run repository-wide regression tests, inspect the build and benchmark results, and verify the branch and commit metadata. |

The scanner benchmark covers 12 checked-in cases. Credential and privacy regression tests cover additional cases beyond that benchmark. Provider generation tests mock the HTTP responses. CPU model tests use small local fixtures, and the desktop tests run Qt offscreen.
