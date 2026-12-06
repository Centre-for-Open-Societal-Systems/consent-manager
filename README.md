# Consent Manager

OpenG2P Consent Management Service.

Documentation (design, API, development, deployment) lives in the OpenG2P GitBook:
https://docs.openg2p.org/ → **Consent Management**
(source: `openg2p-documentation/consent-management/`).

## Branches, environments and promotion

| Branch | Purpose | Deploys to |
| --- | --- | --- |
| `develop` | Integration branch. Every change is a pull request into `develop`. | New Dev |
| `staging` | What runs on staging. Changes only through a promotion pull request. | staging |
| `main` | Released code; release tags are cut here. | (release) |

1. Branch from `develop` (`feat/...`, `fix/...`, `ci/...`, `docs/...`) and open the pull request against `develop`. Merge once the checks are green and the change is reviewed.
2. The merge builds and delivers to New Dev automatically.
3. **Promotion:** a maintainer opens one pull request `develop` → `staging` and merges it with a merge commit (no squash or rebase, so `staging` keeps the commits New Dev ran). The push to `staging` builds and delivers to staging. Staging builds are started only by that push, never by a branch scan.
4. Never commit to `staging` directly. A fix goes into `develop` first and is promoted.
5. Release: pull request `staging` → `main` after staging sign-off, then tag.

Requested protection for `develop` and `staging` (set by an organisation admin): pull request required, checks green, no force push, no deletion. The default branch should be `develop`.

**This repository**

- Jenkins job: DPI Common Services » consent-manager
- `develop`: builds and publishes the images (validation only on other branches)
- `staging`: no `staging` branch yet: these images are not pinned in any environment (New Dev and staging run the consent-management images). Create `staging` from the commit that is first pinned in oan-helm's staging values
- Versions: `eoan/<repo>/<image>:<version>-develop.<build>` (the image tag equals the chart version where there is a chart); tags are immutable, so the version is raised whenever the Jenkins job is recreated
