# Contributing

## Development

### Root npm workspace

```powershell
npm ci
npm run build
npm test
```

The repository uses one npm workspace lockfile at the repository root. Do not create additional lockfiles for `shared` or `extension`.

### Backend

```powershell
cd server
python -m pip install -r requirements.txt
python -m pytest test/
python -m app.migrate
```

Use `ENVIRONMENT=test` and a test database. Never run migrations or tests against real production data.

### VS Code extension

```powershell
npm run build
```

The extension is the `extension` npm workspace and is bundled from `extension/src/extension.ts`.

## Pull Requests

- Keep changes focused.
- Add regression tests for security behavior.
- Do not include credentials or synthetic secret-like values beyond clearly labeled test fixtures.
- Run backend tests, workspace tests, builds, and dependency audits before submission.
