# typewriter-keyboard-ci

Public GitHub Actions CI runner and encrypted release host for the private `CodeEagle/TypewriterKeyboard` repository.

- `Source CI` runs on pushes to `main` and `claude/**`, building the same-named branch of the private source; the release workflows run via manual `workflow_dispatch`.
- Every job checks out the `Packages/Aquatic3DAssets` submodule at the commit the source branch pins, so 3D asset changes are tested together with the app.
- The `ios-swiftpm` job copies every test output line starting with `[bench]` into the job log and a collapsible "ios-swiftpm benchmarks" section of the run summary, so before/after performance numbers can be read without downloading logs.
- A job shown as `cancelled` with no steps and the annotation "The job was not acquired by Runner of type hosted" never ran: GitHub had no macOS runner free. It is not a test failure; start a new run with a new commit on the branch.
- No private source files are stored in this repository.
- No GitHub Actions artifacts or source-derived caches are persisted.
- Release binaries (`.apk.enc` / `.ipa.enc`) are AES-256-CBC encrypted before upload.
