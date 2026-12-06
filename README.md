# typewriter-keyboard-ci

Public GitHub Actions CI runner and encrypted release host for the private `CodeEagle/TypewriterKeyboard` repository.

- `Source CI` runs on pushes to `main` and `claude/**`, building the same-named branch of the private source; the release workflows run via manual `workflow_dispatch`.
- Every job checks out the `Packages/Aquatic3DAssets` submodule at the commit the source branch pins, so 3D asset changes are tested together with the app.
- No private source files are stored in this repository.
- No GitHub Actions artifacts or source-derived caches are persisted.
- Release binaries (`.apk.enc` / `.ipa.enc`) are AES-256-CBC encrypted before upload.
