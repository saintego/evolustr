# Releasing to npm

The five packages (`@evolustr/core`, `client`, `signer`, `react`, `rn`) are released **together, with one version number**. They depend on each other at exact versions, so a release always bumps all five.

Publishing runs in GitHub Actions with npm **trusted publishing** (OIDC): no npm token is stored anywhere, and every version gets a provenance badge linking it to the workflow run that built it. Each package on npmjs.com only accepts this repository's `publish.yml` workflow, running in the `npm` environment (set up in [#21](https://github.com/saintego/evolustr/issues/21)).

Publishing is **staged**: the trusted publishers allow only `npm stage publish`, not `npm publish`. The workflow uploads each version without making it public, and a maintainer then approves it with 2FA. So a stolen workflow run can at most stage a version nobody approves.

## Choosing the version

While the version is `0.x`:

| Change | Bump | Example |
|---|---|---|
| Fixes, docs, dependency updates, new optional features | patch | `0.1.0` → `0.1.1` |
| Anything an app or signer must adapt to: a changed API, or a changed vault or signer-vault format | minor | `0.1.1` → `0.2.0` |
| A version for testers before the real one | prerelease | `0.2.0-beta.1` |

A format change (SPEC.md's version line) always gets a minor bump and a line in the release notes saying what happens to existing vaults.

## Steps

### 1. Set the version (on a branch)

```sh
git switch main && git pull
git switch -c release-0.1.1
node tools/set-version.mjs 0.1.1
npx -y npm@11 install
```

`tools/set-version.mjs` sets the version in all five `package.json` files, in their references to each other, and in the notes demo. `npm install` then updates `package-lock.json`. Use npm 11 (that is what `npx -y npm@11` does): npm 10 rewrites the lockfile and drops its `libc` entries.

### 2. Check

```sh
npm run typecheck
npm test
npm run build
npx -y npm@11 pack --dry-run -w @evolustr/core -w @evolustr/client -w @evolustr/signer -w @evolustr/react -w @evolustr/rn
```

The last command lists what each package would contain, without publishing anything. Each should show the new version, `dist/`, `src/` and its `README.md`.

### 3. Open a PR and merge it

Commit as "Release 0.1.1", open a PR to `main`, and merge it once CI passes. The release is built from `main`, so only merged code is published.

### 4. Run the workflow

GitHub → **Actions** → **Publish to npm** → **Run workflow** (branch `main`) → **Run workflow**.

The run waits for the `npm` environment: open the run, click **Review deployments**, tick `npm` and **Approve and deploy**. It then typechecks, tests, builds, and stages the packages in dependency order (core, signer, client, react, rn). A version that is already on npm, or already staged, is skipped. Nothing is public yet.

### 5. Approve the staged versions

From a computer, logged in with `npm login` (2FA on the account), approve each package in the same order, core first:

```sh
npm stage list @evolustr/core          # shows the stage id of 0.1.1
npm stage approve <stage-id>           # asks for the 2FA code, then publishes
```

Repeat for `signer`, `client`, `react` and `rn`. `npm stage download <stage-id>` fetches the tarball if you want to look inside first; `npm stage reject <stage-id>` throws a staged version away (its number can then be staged again).

### 6. Check the result

```sh
npm view @evolustr/client version dist-tags
```

Each package page on npmjs.com should show the new version and a **Provenance** section that names the workflow run. (`0.1.0` has none: it was published by hand, once, so the trusted publishers could be set up.)

### 7. Tag it and write release notes

GitHub → **Releases** → **Draft a new release** → tag `v0.1.1` (new tag, target `main`) → title `0.1.1` → notes on what changed for apps and signers, breaking changes and format changes first → **Publish release**.

## Prereleases

A version with a suffix (`0.2.0-beta.1`) is published under the npm tag `next` instead of `latest`. So `npm install @evolustr/client` keeps installing the last stable version, and testers opt in with `npm install @evolustr/client@next` (or the exact version). Release the final `0.2.0` the usual way when it's ready.

## When something goes wrong

- **The run failed halfway** (a flaky test or a relay, a network error): run the workflow again. Packages already published are skipped, and the rest are published.
- **`E403` or "not authorized" on publish**: the package's trusted publisher on npmjs.com (package → Settings → Trusted publishing) must say exactly user `saintego`, repository `evolustr`, workflow `publish.yml`, environment `npm`. A renamed workflow file or environment breaks it. "OIDC permission denied for this action" means the workflow ran a command the trusted publisher doesn't allow: with "npm stage publish" permission only, a plain `npm publish` is refused.
- **A staged version was wrong**: `npm stage reject <stage-id>`, fix it on `main`, and run the workflow again.
- **A bad version went out**: a published version can't be changed, and its number can never be used again, even after unpublishing. Publish a fixed patch version. To warn people off the bad one, from a computer logged in with `npm login`:

  ```sh
  npm deprecate @evolustr/client@0.1.1 "Broken: use 0.1.2"
  ```

  Repeat for each affected package. npm allows unpublishing only within 72 hours, and only if nothing depends on the version; deprecating is almost always the better choice.
- **A new package**: add it to the loop in `.github/workflows/publish.yml`, to `PACKAGES` in `tools/set-version.mjs` and to the root `build` script. It has to exist on npm before it can have a trusted publisher, so publish its first version by hand (`npm publish -w @evolustr/<name>` after `npm login`), then add the trusted publisher and set "Require two-factor authentication and disallow tokens", as for the others.
