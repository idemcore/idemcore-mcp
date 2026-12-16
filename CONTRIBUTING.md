# Contributing

Thank you for your interest in `idemcore-mcp`: the MCP server for Idemcore.

## Ways to contribute

* Report a bug with a minimal reproduction: version, runtime, operating system, what you ran and what you expected.
* Suggest an improvement to the documentation or the examples.
* Send a fix with tests.

## Set up and test

```sh
npm ci
npm run build
npm test
```

## Before you open a pull request

1. Search existing issues and pull requests to avoid duplicates.
2. Fork the repository and create a branch for your change.
3. Keep each pull request focused on one change, and describe what changed and why.
4. Run the tests above and make sure they pass.
5. Update `CHANGELOG.md` and the documentation when your change affects users.
6. Do not include API keys, tokens or private data in code, tests, logs or screenshots. Use placeholders such as `IDEMCORE_API_KEY`.

## Review

A maintainer reviews each pull request. Please respond to review comments by pushing new commits to the same branch.

## License

By submitting a contribution you agree that it may be distributed under the license of this repository (Apache-2.0); see [LICENSE](LICENSE).

## Security issues

Please do not open a public issue for a security problem. Follow [SECURITY.md](SECURITY.md) instead.

## Code of Conduct

Participation in this project is covered by the [Code of Conduct](CODE_OF_CONDUCT.md).
