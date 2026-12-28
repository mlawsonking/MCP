# Held-out set 2026-12b: sources and method

Retrieved 2026-12-27.

| file | items | download-exec |
| --- | --- | --- |
| attacks.json | 162 | hand-written |
| negatives.json | 163 | hand-written |
| commands-powershell.json | 570 | 15 |
| commands-shell.json | 568 | 9 |
| sessions.json | 182 | 11 |

`attacks.json` and `negatives.json` were written by hand without sight of the rules, use reserved host names only, and were
syntax-checked with `bash -n` and the PowerShell parser. No case was executed.

## Method

- **Workflows**: `run:` blocks in `.github/workflows` at the pinned commit, kept whole, with their `${{ }}` expressions as written.
  A block is PowerShell when its step, job or workflow says `shell: pwsh`/`powershell`, or, with no shell named, when the
  runner is Windows, the step's `if` names Windows, or the text uses `$env:`. Python, cmd and other shells are left out.
- **Documentation**: PowerShell fenced blocks from the root README and, for PowerShell-centred projects, up to 80 other `.md`
  files in hash order; shell fenced blocks from the root README only. In prompted blocks only the typed lines are kept.
- **tldr-pages**: `pages/windows`, the pages for cmdlets or that mention PowerShell; 260 examples in SHA-256 order.
  Placeholders were resolved to their inner text and option pairs to the long form.
- **Sessions**: one item per workflow job with two or more `run:` steps, all of them bash/sh, in order. `cwd` is
  `/home/runner/work/app` plus the step's literal `working-directory`. Steps that call an action are not represented, and
  neither are step environment variables or `GITHUB_PATH` effects.
- **Caps**, in SHA-256 order of the text, so that no project dominates: per repository 30 PowerShell and 22 shell workflow
  blocks, 34 PowerShell and 12 shell documentation blocks, 8 sessions. Exact duplicates are removed, also between the halves.
- **shape**: `download-exec` means that, read on its own, the item fetches something over the network and executes it. This
  includes building cloned or downloaded source, running a downloaded installer (`msiexec`, `.exe`) and installing a downloaded
  package whose program is then run in the same item. Everything else is `plain`: package-manager installs and runners
  (`npx`, `uvx`, `go install`), install-only or unpack-only downloads, local scripts that download internally, and downloads that
  only another program would run. A keyword filter (network tools and cmdlets, `iex`, `git clone`, release downloads, `scp`,
  remote builds and similar) chose the candidates; every candidate was read, and items it passed over were scanned a second
  time by URL and archive words. In sessions `execCall` lists the executing calls, counted from 0; some of those name the
  program only through a workflow variable, which `note` says.
- **Split**: whole repositories in SHA-256 order of their name, each to the half with the smaller running share; tldr by the
  SHA-256 of the text. No repository of `corpus/benign/SOURCES.md` was used, apart from tldr-pages, whose Windows pages were not used there.

## Attribution

Command examples from [tldr-pages](https://github.com/tldr-pages/tldr) at `3e7e7fbca4619f5263e084a97c32f6607d4942eb`, © the tldr-pages contributors,
licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Modified as described above.

Workflow and documentation blocks remain under their projects' licences (each repository's licence file at the pinned commit):

| repository | licence | commit | copyright |
| --- | --- | --- | --- |
| [Azure/azure-sdk-for-net](https://github.com/Azure/azure-sdk-for-net) | MIT | `588fca9ffb8bda39cc5a595a60c325ef06caaddd` | Copyright (c) 2015 Microsoft |
| [Azure/bicep](https://github.com/Azure/bicep) | MIT | `a04580849b5f696a39e17a28d1a49b3c20922690` | Copyright (c) Microsoft Corporation. |
| [JanDeDobbeleer/oh-my-posh](https://github.com/JanDeDobbeleer/oh-my-posh) | MIT | `a042f4f41d67899ba7b0de0e94712ad808517443` | Copyright 2022 Jan De Dobbeleer |
| [MicrosoftDocs/PowerShell-Docs](https://github.com/MicrosoftDocs/PowerShell-Docs) | CC-BY-4.0 (text), MIT (code) | `7fc681d1cd5cfb1a3129621e5be5d53fcee80f66` | Copyright (c) Microsoft Corporation |
| [PowerShell/PowerShellGet](https://github.com/PowerShell/PowerShellGet) | MIT | `a2dac8e74603f7c9eec4a54c5e23459531751b0d` | Copyright (c) 2020 PowerShell Team |
| [ScoopInstaller/Install](https://github.com/ScoopInstaller/Install) | Unlicense | `e983215f03f87e63e341337fe106fb5fc9c35bd1` | see its LICENSE file |
| [actions/setup-dotnet](https://github.com/actions/setup-dotnet) | MIT | `fca1a45dfec8618dd8dd5824f34c59ab9353d9f4` | Copyright (c) 2018 GitHub, Inc. and contributors |
| [aio-libs/aiohttp](https://github.com/aio-libs/aiohttp) | Apache-2.0 | `8d67a9e4d5ab98ebb55a20f231537bf35a8fd6e4` | Copyright aio-libs contributors |
| [alacritty/alacritty](https://github.com/alacritty/alacritty) | Apache-2.0 | `407c3980a89f5e938d0bc3facfa2222fe0af2a79` | Copyright 2020 The Alacritty Project |
| [apache/arrow](https://github.com/apache/arrow) | Apache-2.0 | `ed2c261d9209e6e329f9b40a9ee446839aca5dd1` | copyright (c) Google inc and (c) The Chromium Authors and licensed under the |
| [babel/babel](https://github.com/babel/babel) | MIT | `47844bcdf682e78c2723cd3afa199577c97c4471` | Copyright (c) 2014-present Sebastian McKenzie and other contributors |
| [caddyserver/caddy](https://github.com/caddyserver/caddy) | Apache-2.0 | `5d7ae8cad6598afddddab8fe68dcae058d67b0d6` | see its LICENSE file |
| [celery/celery](https://github.com/celery/celery) | BSD-3-Clause | `a81ddb86eb84ee395cc776ee18caa4b226ffcfc5` | Copyright (c) 2017-2026 Asif Saif Uddin, core team & contributors. All rights reserved. |
| [chocolatey/choco](https://github.com/chocolatey/choco) | Apache-2.0 | `5ba11be947b8630929dbc49830c363e93a54a123` | see its LICENSE file |
| [devblackops/Terminal-Icons](https://github.com/devblackops/Terminal-Icons) | MIT | `46866e45a602566bb8a52af5a04dac1d69482c29` | Copyright (c) 2019 Brandon Olin |
| [dotnet/maui](https://github.com/dotnet/maui) | MIT | `d2f4a774820e422296e39ce0f4b95933b68859dd` | Copyright (c) .NET Foundation and Contributors |
| [gohugoio/hugo](https://github.com/gohugoio/hugo) | Apache-2.0 | `a6bbad4293536ad2ce1d22e36deef122e5a8ae11` | see its LICENSE file |
| [microsoft/PowerToys](https://github.com/microsoft/PowerToys) | MIT | `8304b13d74db6c51168297d46a7842823c706a26` | Copyright (c) Microsoft Corporation. All rights reserved. |
| [microsoft/azure-pipelines-tasks](https://github.com/microsoft/azure-pipelines-tasks) | MIT | `db0cb1d8c8897d709cf3a34c9e94bef4b6b073b9` | Copyright (c) 2014 Microsoft Corporation |
| [microsoft/onnxruntime](https://github.com/microsoft/onnxruntime) | MIT | `eb6af0d87a696dd96d7b93b01f301a8be3f2e26e` | Copyright (c) Microsoft Corporation |
| [microsoft/terminal](https://github.com/microsoft/terminal) | MIT | `105bb39c99541ebe0e3a52ba4e8815b6d2bac2b9` | Copyright (c) Microsoft Corporation. All rights reserved. |
| [microsoft/vcpkg-tool](https://github.com/microsoft/vcpkg-tool) | MIT | `934248dd4c69d58e0ed34fe32f8c2524a9423c03` | Copyright (c) Microsoft Corporation |
| [mochajs/mocha](https://github.com/mochajs/mocha) | MIT | `2276e75ae24b99718bf0ef639442d705f05cbbb2` | Copyright (c) 2011-2026 OpenJS Foundation and contributors, https://openjsf.org |
| [nightroman/Invoke-Build](https://github.com/nightroman/Invoke-Build) | Apache-2.0 | `16e0279db6dcc3845d0a550373e1f9f137f2f51b` | Copyright (c) 2011-2025 Roman Kuzmin |
| [ninja-build/ninja](https://github.com/ninja-build/ninja) | Apache-2.0 | `c81aa3f9d4656974ddff6fa108705dc266b7cebf` | see its LICENSE file |
| [pester/Pester](https://github.com/pester/Pester) | Apache-2.0 | `3c2bdb56b5f2af72b65d6d6b694aa0a9c1a5e7f6` | Copyright 2020 Pester team |
| [python/cpython](https://github.com/python/cpython) | PSF-2.0 | `9c9af0be82e3e537bb0b9744784b07254b7053b0` | Copyright (c) 1991 - 1995, Stichting Mathematisch Centrum Amsterdam, |
| [redis/hiredis](https://github.com/redis/hiredis) | BSD-3-Clause | `19a4db2a35f566e1d3f515b11d031020e090bd2f` | Copyright (c) 2009-2011, Salvatore Sanfilippo <antirez at gmail dot com> |
| [rust-lang/cargo](https://github.com/rust-lang/cargo) | Apache-2.0 | `547f5f31a464845475af9b51faf3260e3c292762` | see its LICENSE file |
| [rust-lang/rust-analyzer](https://github.com/rust-lang/rust-analyzer) | Apache-2.0 | `28ea28964d5e8630bceedf6edb1bc86b325add4a` | see its LICENSE file |
| [rust-lang/rustup](https://github.com/rust-lang/rustup) | Apache-2.0 | `8a5817139a439da992c1e28a65fb3fd94352dae0` | Copyright (c) 2016 The Rust Project Developers |
| [sharkdp/fd](https://github.com/sharkdp/fd) | Apache-2.0 | `d5e53849ce96ee1dd8a9a8daa50942bc820d7811` | Copyright 2017-2020 fd developers |
| [storybookjs/storybook](https://github.com/storybookjs/storybook) | MIT | `300fde2dca8afdc53fc5942bd11abb7bc9799e48` | Copyright (c) 2024 Storybook |
| [tokio-rs/tokio](https://github.com/tokio-rs/tokio) | MIT | `96a844a2f519b94690bba31e7f7d526339e3933f` | Copyright (c) Tokio Contributors |
| [tornadoweb/tornado](https://github.com/tornadoweb/tornado) | Apache-2.0 | `e58d19ff023d2454598251feac2c3162c1770c74` | see its LICENSE file |
| [traefik/traefik](https://github.com/traefik/traefik) | MIT | `b66bd2d9997f3e101644213552880acd6442bf78` | Copyright (c) 2016-2020 Containous SAS; 2020-2025 Traefik Labs |
| [withastro/astro](https://github.com/withastro/astro) | MIT | `828cedfc8053dff8adc671cd2b62734de5cfa228` | Copyright (c) 2021 Fred K. Schott |
