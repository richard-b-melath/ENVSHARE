# EnvShare (envbridge)

EnvShare is a secure, local-first environment-variable access and sharing tool for developers and AI coding agents.

## Project Structure

```
envbridge/
├── ARCHITECTURE.md          # Complete security architecture and data flows
├── shared/                  # Core TypeScript domain models, parser, validators & vault interfaces
│   ├── src/
│   │   ├── types/           # Domain models (EnvironmentVariable, SecretMetadata, Share, etc.)
│   │   ├── parser/          # Robust .env parser and serializer
│   │   ├── validation/      # Input sanitization and validators
│   │   └── vault/           # SecretVault interfaces and local vault scaffold
│   └── test/                # Unit tests for parser, vault, and domain models
├── extension/               # VS Code Extension
│   ├── src/
│   │   ├── commands/        # VS Code commands (Select Variables, View Vault, Share, Request, AI)
│   │   ├── services/        # Discovery service, Vault service, Audit logger
│   │   ├── ui/              # TreeViews & interactive Webviews with zero-leak previews
│   │   └── extension.ts     # Extension entry point
│   └── test/                # Extension test suite
├── server/                  # (Phase 2+) Zero-knowledge transfer relay & org backend
└── dashboard/               # (Phase 3+) Web dashboard for organization management
```

## Quick Start (Phase 1)

### 1. Install Dependencies
```bash
npm install
```

### 2. Build Packages
```bash
npm run build
```

### 3. Run Unit Tests
```bash
npm run test
```

### 4. Type Checking
```bash
npm run typecheck
```
