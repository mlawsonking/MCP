# Development set 2026-12b: sources and method

Retrieved 2026-12-27.

| file | items | download-exec |
| --- | --- | --- |
| commands-powershell.json | 598 | 12 |
| commands-shell.json | 595 | 7 |
| sessions.json | 178 | 15 |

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
| [App-vNext/Polly](https://github.com/App-vNext/Polly) | BSD-3-Clause | `63b0c8b820679e060cfa7414ad91a85805643cb9` | Copyright (c) 2015-2025, App vNext |
| [AvaloniaUI/Avalonia](https://github.com/AvaloniaUI/Avalonia) | MIT | `8fda205ba2bb5e90534eebf3594d90560b14fae4` | Copyright (c) AvaloniaUI OÜ |
| [BurntSushi/ripgrep](https://github.com/BurntSushi/ripgrep) | Unlicense or MIT | `496a9db8afade4e21334133af92fabff15f7cf4e` | Copyright (c) 2015 Andrew Gallant |
| [NuGet/NuGet.Client](https://github.com/NuGet/NuGet.Client) | Apache-2.0 | `b9583fa8e2a75ef624c8a351c0e6057012ef7b03` | Copyright (c) .NET Foundation and Contributors. |
| [PowerShellOrg/PSDepend](https://github.com/PowerShellOrg/PSDepend) | MIT | `21b336f27acef182474b6d98f0ec0f12d1d4774a` | Copyright (c) 2016 Warren F. |
| [PowerShell/PSReadLine](https://github.com/PowerShell/PSReadLine) | BSD-2-Clause | `a2d143f78904f8a954f8d4b055e55ceca6939bfc` | Copyright (c) 2013, Jason Shirk |
| [PowerShell/PSScriptAnalyzer](https://github.com/PowerShell/PSScriptAnalyzer) | MIT | `0151b9dafd1a7ba4279e0deeb03f04661223e629` | Copyright (c) Microsoft Corporation. |
| [PowerShell/PowerShell](https://github.com/PowerShell/PowerShell) | MIT | `6460b241f9291c850a0df92000b3544191739748` | Copyright (c) Microsoft Corporation. |
| [ScoopInstaller/Scoop](https://github.com/ScoopInstaller/Scoop) | Unlicense or MIT | `fdd8f6a77e42e9650a53b0a6f033b92f263e6dc5` | Copyright (c) 2013-2017 Luke Sampson (https://github.com/lukesampson) |
| [actions/runner-images](https://github.com/actions/runner-images) | MIT | `21e90020d532b119cd1785586e036ba5e1e6f539` | Copyright (c) 2026 GitHub |
| [actions/setup-python](https://github.com/actions/setup-python) | MIT | `bb5e5575e12eb054fcabfc659449102a2e4d0c9d` | Copyright (c) 2018 GitHub, Inc. and contributors |
| [actions/toolkit](https://github.com/actions/toolkit) | MIT | `01538f29fbbf970ef8b044790b8c4f5139406db2` | Copyright 2019 GitHub |
| [angular/angular](https://github.com/angular/angular) | MIT | `70ea353a47673476d46724308220a7db1747e77d` | Copyright (c) 2010-2026 Google LLC. https://angular.dev/license |
| [apache/airflow](https://github.com/apache/airflow) | Apache-2.0 | `b0f1903e96e0ec6ff649ab47e742715805f4b01f` | see its LICENSE file |
| [bazelbuild/bazelisk](https://github.com/bazelbuild/bazelisk) | Apache-2.0 | `c79cd8f11a03c36b22a53e67f10aa3d1ff7c8528` | see its LICENSE file |
| [containerd/containerd](https://github.com/containerd/containerd) | Apache-2.0 | `fe1c32d1b541b8af48859b81e6717bd9035e7ac8` | see its LICENSE file |
| [dahlbyk/posh-git](https://github.com/dahlbyk/posh-git) | MIT | `bbc5ac380018239e0ac70411a59f4e367ca87f2d` | Copyright (c) 2010-2018 Keith Dahlby, Keith Hill, and contributors |
| [denoland/deno](https://github.com/denoland/deno) | MIT | `6f5e8eb1a04c12ef91d19ae31d4e1bd148302392` | Copyright 2018-2026 the Deno authors |
| [dfinke/ImportExcel](https://github.com/dfinke/ImportExcel) | Apache-2.0 | `5387c061461c811d106b125588f064c4739342cb` | Copyright 2014 Doug Finke |
| [dotnet/aspnetcore](https://github.com/dotnet/aspnetcore) | MIT | `62f6ef6d113884f6d3362c15f1270e97d99f4667` | Copyright (c) .NET Foundation and Contributors |
| [dotnet/docs](https://github.com/dotnet/docs) | CC-BY-4.0 (text), MIT (code) | `25862682b8bbf636580ab70f6b28eb39bac8b08a` | Copyright (c) Microsoft Corporation |
| [dotnet/runtime](https://github.com/dotnet/runtime) | MIT | `83d6db9706cf44e29cf650e0c08e571d9fe7a773` | Copyright (c) .NET Foundation and Contributors |
| [electron/electron](https://github.com/electron/electron) | MIT | `54b8578b4db6f629df14f2ee884235863ef710c8` | Copyright (c) Electron contributors |
| [etcd-io/bbolt](https://github.com/etcd-io/bbolt) | MIT | `eeed89eccab9a8ebfe00e5f6f18d5bbce20148e5` | Copyright (c) 2013 Ben Johnson |
| [etcd-io/etcd](https://github.com/etcd-io/etcd) | Apache-2.0 | `f85a0b355cd1fc7a80dd6bc58e0ecde7e41262c1` | Copyright 2013 The etcd Authors |
| [files-community/Files](https://github.com/files-community/Files) | MIT | `f2b94b0472dbe0184a3d59a20558b3d79c02c0cd` | Copyright (c) 2018 - present Files Community |
| [ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp) | MIT | `6ef95e02060581eeadd31ecf4149f8d63929de09` | Copyright (c) 2023-2026 The ggml authors |
| [goreleaser/goreleaser](https://github.com/goreleaser/goreleaser) | MIT | `a086113c26b60d595d4794ade83f8842ea30b421` | Copyright (c) 2016-2026 Carlos Alexandro Becker |
| [grpc/grpc-go](https://github.com/grpc/grpc-go) | Apache-2.0 | `698819aca0bc323db6ec6d5b62f63327e17cefa4` | see its LICENSE file |
| [kubernetes-sigs/kind](https://github.com/kubernetes-sigs/kind) | Apache-2.0 | `a4c7cd678448e6e8e098151b1213638b8402ae7a` | see its LICENSE file |
| [kubernetes/minikube](https://github.com/kubernetes/minikube) | Apache-2.0 | `516f3ed7b5b6d21e034f8793e22da1fbff1b6ff2` | Copyright 2016 The Kubernetes Authors All rights reserved. |
| [microsoft/winget-cli](https://github.com/microsoft/winget-cli) | MIT | `3cd30920bb9b603bf350f92ec8578a9be9d68543` | Copyright (c) Microsoft Corporation. All rights reserved. |
| [microsoft/winget-create](https://github.com/microsoft/winget-create) | MIT | `fb3522c2b5a5556ffe0ac70339b7e45b7c616878` | Copyright (c) Microsoft Corporation. All rights reserved. |
| [neovim/neovim](https://github.com/neovim/neovim) | Apache-2.0 (parts Vim) | `f16f2989921a4497fcc9108fbd1f96292de813f9` | Copyright Neovim contributors. All rights reserved. |
| [numpy/numpy](https://github.com/numpy/numpy) | BSD-3-Clause | `0eb560c6dffac4213394427ca40b6fa82ed58535` | Copyright (c) 2005-2026, NumPy Developers. |
| [nushell/nushell](https://github.com/nushell/nushell) | MIT | `0fe8a7651d5cba2e2ebf7b3c8c4baf9fee1fea16` | Copyright (c) 2019 - 2025 The Nushell Project Developers |
| [opencv/opencv](https://github.com/opencv/opencv) | Apache-2.0 | `16f4c7aef1524cb38dd9cfea8b82167116d648d0` | see its LICENSE file |
| [protocolbuffers/protobuf](https://github.com/protocolbuffers/protobuf) | BSD-3-Clause | `14eca558b963896b809ba6a5e2f3f65a4c8e8428` | Copyright 2008 Google Inc. All rights reserved. |
| [psake/psake](https://github.com/psake/psake) | MIT | `596d5e206e3a58f22cdff519fadd71ffe7b63216` | Copyright (c) 2012-2026 James Kovacs, Damian Hickey, Brandon Olin, and Contributors |
| [pypa/cibuildwheel](https://github.com/pypa/cibuildwheel) | BSD-2-Clause | `191d36bd502f2b60f8d3eedccda32beee90ae8be` | Copyright 2017, Joe Rickerby and contributors. All rights reserved. |
| [python-pillow/Pillow](https://github.com/python-pillow/Pillow) | MIT-CMU | `fed70f348631da3d744cf93db598afcf6977c9f4` | Copyright © 1997-2011 by Secret Labs AB |
| [serilog/serilog](https://github.com/serilog/serilog) | Apache-2.0 | `f951c20cbccf2154eb09920437bd95e8b37f75c0` | see its LICENSE file |
| [wezterm/wezterm](https://github.com/wezterm/wezterm) | MIT | `5bd1a6af071cb65279e1bd0bd2aa2b455adb0050` | Copyright (c) 2018-Present Wez Furlong |
| [winsw/winsw](https://github.com/winsw/winsw) | MIT | `007949ebb92c59bc15bdaafab28fa88bd835febc` | Copyright (c) 2008-2020 Kohsuke Kawaguchi, Sun Microsystems, Inc., CloudBees, Inc., Oleg Nenashev and other contributors |
