# TailSocks Docs

This folder contains the documentation for TailSocks, which is built with Hugo and hosted on Vercel at [tailsocks.italypaleale.me](https://tailsocks.italypaleale.me). Pushing a stable `v*` tag deploys that tag to production through the [Deploy docs](../.github/workflows/docs.yaml) workflow. Prerelease tags such as `v1.2.0-rc.1` can be deployed manually to a non-production environment.

To deploy manually, select `main` in the **Run workflow** menu. Enter the branch or tag to publish in `ref` and the Vercel environment in `environment`. The default is `preview`. You can also enter a custom environment slug. For a manual production deploy, set `ref` to `main` and `environment` to `production`.
