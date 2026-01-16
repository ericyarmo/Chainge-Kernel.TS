# Contributing to Chainge Kernel for TypeScript

Thank you for your interest in contributing to the Chainge Kernel! This document provides guidelines for contributing to the TypeScript implementation.

## Code of Conduct

Be respectful, inclusive, and constructive. We're building infrastructure for trust - let's embody that in our community.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/YOUR_USERNAME/Chainge-Kernel.TS.git`
3. Install dependencies: `npm install`
4. Create a branch: `git checkout -b feature/your-feature`
5. Make your changes
6. Run tests: `npm test`
7. Build: `npm run build`
8. Commit with clear messages
9. Push and open a Pull Request

## Development Setup

```bash
# Clone
git clone https://github.com/ericyarmo/Chainge-Kernel.TS.git
cd Chainge-Kernel.TS

# Install
npm install

# Build
npm run build

# Test
npm test

# Test (watch mode)
npm run test:watch
```

## Golden Vector Compatibility

**Critical**: All changes must maintain compatibility with the golden vector test suite. These vectors ensure byte-for-byte compatibility across all Chainge Kernel implementations (Rust, Swift, Go, etc.).

```bash
npm test
```

If golden tests fail, your changes break cross-platform compatibility and cannot be merged.

## What We're Looking For

### Good Contributions

- Bug fixes with test coverage
- Performance improvements (with benchmarks)
- Documentation improvements
- Additional test cases
- Browser compatibility improvements

### Before Adding Features

The Chainge Kernel is intentionally minimal. Before proposing new features:

1. Check if other implementations have the feature
2. Open an issue to discuss the design
3. Consider if it belongs in application code instead

## Pull Request Guidelines

### PR Checklist

- [ ] All tests pass (`npm test`)
- [ ] Golden vector tests pass
- [ ] TypeScript compiles without errors (`npm run build`)
- [ ] Code follows project conventions
- [ ] Public APIs have TSDoc comments
- [ ] No unnecessary dependencies added
- [ ] Commit messages are clear and descriptive

### Commit Messages

```
feat: Add browser crypto support

- Add Web Crypto API fallback
- Update build configuration
- Add browser tests
```

Use prefixes: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `perf:`

## Code Style

- Use TypeScript strict mode
- Use meaningful variable names
- Document public APIs with TSDoc comments
- Keep functions focused and testable
- Prefer `const` over `let`
- Use `readonly` for immutable properties

## Testing

### Running Tests

```bash
# All tests
npm test

# Watch mode
npm run test:watch
```

### Writing Tests

```typescript
import { describe, it, expect } from 'vitest';
import { Receipt, Keypair } from '../src';

describe('YourFeature', () => {
  it('should do something', () => {
    // Arrange
    const keypair = Keypair.generate();

    // Act
    const receipt = Receipt.create(
      keypair,
      'test/v1',
      [],
      new TextEncoder().encode('test')
    );

    // Assert
    expect(() => receipt.verifySync()).not.toThrow();
  });
});
```

## Security

If you discover a security vulnerability, please email security@chainge.io instead of opening a public issue.

## Questions?

- Open a GitHub Issue for bugs or feature discussions
- Check existing issues before creating new ones

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

Thank you for helping make Chainge Kernel better!
