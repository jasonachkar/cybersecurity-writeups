# Contributing

Check [open issues](https://github.com/jasonachkar/cybersecurity-writeups/issues) and the [roadmap](ROADMAP.md) before proposing work. For sensitive reports, follow [SECURITY.md](SECURITY.md).

## Preparing a change

Start from current `main`. Use `features/short-description` or `bug/short-description`. Describe the affected article, lab or tool and its revision and the behavior a reader can verify. Keep unrelated changes separate.

## Local checks

Follow [AGENTS.md](AGENTS.md) and the [metadata guide](docs/METADATA.md). Cite primary sources next to claims. Label example status, document prerequisites and include a failure case. Run `npm ci --ignore-scripts` and `npm run validate`. Keep cloud examples offline.

## Review

Link the issue and list the commands, results and checks still outstanding. Include a sanitized fixture or screenshot where useful. Describe compatibility impact and how to recover if the change fails.
