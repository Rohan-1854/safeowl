# Publishing a release

## Every release
1. Raise the version in `package.json`, `src-tauri/tauri.conf.json` and the `Cargo.toml` files that carry it.
2. Run `cargo test --workspace`, `npm test`, then `npm run installer`. It prints the SHA-256 and stops if your user name is inside the programs.
3. Run `npm run licenses` to refresh `THIRD-PARTY-LICENSES.txt`.
4. Test installing, updating and uninstalling on a spare or virtual PC.
5. Create the GitHub release. Attach the installer, `SHA256SUMS.txt` and `THIRD-PARTY-LICENSES.txt`.

## First time on GitHub
- Turn on two-factor sign-in.
- Commit with your GitHub `noreply` address, so your own email address does not become public.
- Turn on **Settings > Security > Private vulnerability reporting**. `SECURITY.md` depends on it.
- Wait for the **Build** check to pass before creating the release.

## Signing
Unsigned installers make Windows show "Unknown publisher" and often a SmartScreen warning. [SignPath Foundation](https://signpath.org/terms) signs open source projects for free, but decides case by case. It asks for:
- an OSI-approved license and a version that is already released
- active maintenance and some public reputation
- two-factor sign-in for everyone on the team
- builds made automatically from the public source
- a "Code signing policy" section on the home page and download page

If accepted, add this section to the README, with the real names:

> ## Code signing policy
> Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org)
>
> Committers and reviewers: (names). Approvers: (names).
>
> This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

Do not add it before being accepted, because it would not be true.
