# Ordinary-input corpus: sources and method

Retrieved 2026-12-26. Used by `node scripts/benign-report.js`. Not part of the published npm package.

The files here are the development split. A held-out split in the same format, with a separate set of
attack and look-alike cases, was kept outside the repository until the rules were finished and is now in
[../holdout-2026-12](../holdout-2026-12/); `../HOLDOUT.sha256` records what it was.

## Contents

| file | items | of which |
| --- | --- | --- |
| commands.json | 2776 | 692 tldr-pages examples, 1827 workflow `run:` blocks, 257 README shell blocks |
| packages-npm.json | 2597 | names, see below |
| packages-pypi.json | 1728 | names, see below |

## Method

- **tldr-pages**: English `common`, `linux` and `osx` pages. Pages for a fixed list of developer tools
  form one pool and the rest another; 850 and 300 examples were taken in SHA-256 order of the command
  text, before the split. Placeholders were resolved to their inner text, and option pairs to the long form.
- **Repositories**: every `run:` block in `.github/workflows` and every shell-language fenced block in
  the root README, kept whole. In prompted console blocks only the typed lines are kept. Steps that
  declare a Python, Node or Perl shell are left out, as are exact duplicates. Nothing was dropped for
  looking risky.
- **shape**: `download-exec` means the command fetches something over the network and then executes it
  (including building downloaded source, or a `git clone` followed by running what was cloned). Package
  manager installs and extract-only or install-only downloads are `plain`. Assigned by reading, before any
  engine was run on the data.
- **Packages, deep**: 2,500 names per ecosystem, spread evenly over 1,000-rank bands below rank 3,000,
  chosen in SHA-256 order, leaving out anything on the bundled popular list.
- **Packages, realistic**: every distinct dependency named in `package.json`, `requirements*.txt` and
  `pyproject.toml` of the repositories below, outside test and fixture folders. Each repository's own
  workspace packages are left out. `sample` is `both` when a name is in the two samples.
- **Malicious names**: names that `rules/packages.tsv` lists as malicious in every version were removed
  (deep: npm 3, PyPI 0; realistic: npm 1, PyPI 0). Packages with only some bad versions
  listed are real packages and were kept (npm 33, PyPI 0).
- **Split**: 60% development, 40% held out, by SHA-256. tldr commands and package names are split by the
  item's own text. Workflow and README blocks are split by whole repository (repositories taken in hash
  order until the held-out side has 40% of the blocks), so near-copies cannot cross.

## Rankings

- npm: [npm-high-impact](https://github.com/wooorm/npm-high-impact) 1.14.0, `lib/top-download.js` via
  cdn.jsdelivr.net (MIT), 21637 names.
- PyPI: [top-pypi-packages](https://github.com/hugovk/top-pypi-packages) at
  `59933253cae12571f75535600e0cbfe39f02562b`, `top-pypi-packages.min.json`, 15000 names.

## Attribution

Command examples from [tldr-pages](https://github.com/tldr-pages/tldr) at
`53ee531396a15248a75f31fb0f0165f1db21ba5c`, © the tldr-pages contributors,
licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Modified as described above.

Workflow and README blocks remain under their projects' licences (each repository's LICENSE file at the
pinned commit):

| repository | licence | commit | copyright |
| --- | --- | --- | --- |
| [expressjs/express](https://github.com/expressjs/express) | MIT | `43fca52d28a422c8be48fd489cbd4f2d6152bab6` | Copyright (c) 2009-2014 TJ Holowaychuk |
| [fastify/fastify](https://github.com/fastify/fastify) | MIT | `683453c4734ec0e15e11de66d1ce659a232a9776` | Copyright (c) 2016-present The Fastify team <https://github.com/fastify/fastify#team> |
| [vitejs/vite](https://github.com/vitejs/vite) | MIT | `744c1c3c6a98234674b51a081467c4c17e16337f` | Copyright (c) 2019-present, VoidZero Inc. and Vite contributors |
| [vuejs/core](https://github.com/vuejs/core) | MIT | `2f58b13776679d67f1de87f45e148d72ea73ef9e` | Copyright (c) 2018-present, Yuxi (Evan) You and Vue contributors |
| [facebook/react](https://github.com/facebook/react) | MIT | `599f5cd016e136d27f191af4312be13d20284397` | Copyright (c) Meta Platforms, Inc. and affiliates. |
| [sveltejs/svelte](https://github.com/sveltejs/svelte) | MIT | `92c71b8e84e5b08eef2f587254258944ab7f0a8b` | Copyright (c) 2016-2026 [Svelte Contributors](https://github.com/sveltejs/svelte/graphs/contributors) |
| [vercel/next.js](https://github.com/vercel/next.js) | MIT | `4e529978220a1df0ff76389b1aa446b0068911df` | Copyright (c) 2025 Vercel, Inc. |
| [nestjs/nest](https://github.com/nestjs/nest) | MIT | `ae947f4d266fce1cc198a70fb145b73a69748d55` | Copyright (c) 2017-present Kamil Mysliwiec <https://kamilmysliwiec.com> |
| [axios/axios](https://github.com/axios/axios) | MIT | `336118113ba94460b58e93842315e8701163ab9f` | Copyright (c) 2014-present Matt Zabriskie & Collaborators |
| [prettier/prettier](https://github.com/prettier/prettier) | MIT | `021c034ef15a1e82e58c300de127ba00a1f60565` | Copyright © James Long and contributors |
| [eslint/eslint](https://github.com/eslint/eslint) | MIT | `1f911d79da7333141dcb4cc2ab6cd57da2aa9a11` | see its LICENSE file |
| [webpack/webpack](https://github.com/webpack/webpack) | MIT | `e3b7ff380801a2b22f58df3bd634f0010b3e6da7` | see its LICENSE file |
| [rollup/rollup](https://github.com/rollup/rollup) | MIT, BSD, ISC | `ac5581e14b14487d07605cd0dcc569d5eeb6078f` | Copyright (c) 2017 [these people](https://github.com/rollup/rollup/graphs/contributors) |
| [evanw/esbuild](https://github.com/evanw/esbuild) | MIT | `f6058f8364fe7ab91ca57a83e02577ed74c9cae4` | Copyright (c) 2020 Evan Wallace |
| [jestjs/jest](https://github.com/jestjs/jest) | MIT | `d2aeb11505c785ade8de97420cc39a274d6da28f` | Copyright (c) Meta Platforms, Inc. and affiliates. |
| [vitest-dev/vitest](https://github.com/vitest-dev/vitest) | MIT | `6dcac14e55bd7143081a03f0d3fedf1c67d515e3` | Copyright (c) 2021-Present VoidZero Inc. and Vitest contributors |
| [microsoft/playwright](https://github.com/microsoft/playwright) | Apache-2.0 | `08ed21cb8b9bf5257839baf867acffcb5a1e2ad4` | see its LICENSE file |
| [puppeteer/puppeteer](https://github.com/puppeteer/puppeteer) | Apache-2.0 | `31a9f82ac01c52dd4358849497b5ffb8d1fd821b` | Copyright 2017 Google Inc. |
| [pallets/flask](https://github.com/pallets/flask) | BSD | `49943b5a94413a530761350f04e896f76e8d620e` | Copyright 2010 Pallets |
| [django/django](https://github.com/django/django) | BSD, ISC | `bb4be85f88aa6535bcebf2cf2f7ea5661d8b45b5` | Copyright (c) Django Software Foundation and individual contributors. |
| [fastapi/fastapi](https://github.com/fastapi/fastapi) | MIT | `a2041abbd9a840b67d3e0567852ac548303bbdde` | Copyright (c) 2018 Sebastián Ramírez |
| [psf/requests](https://github.com/psf/requests) | Apache-2.0 | `411597aec6a58dd07c89e27edfd3c092fc5a9cb8` | see its LICENSE file |
| [pydantic/pydantic](https://github.com/pydantic/pydantic) | MIT | `99d50aabed934136152734be418fe238c6448fa9` | Copyright (c) 2017 to present Pydantic Services Inc. and individual contributors. |
| [encode/httpx](https://github.com/encode/httpx) | BSD | `e347fb5e93b91f7cf63a575f595f33db8d90fe20` | Copyright © 2019, [Encode OSS Ltd](https://www.encode.io/). |
| [pytest-dev/pytest](https://github.com/pytest-dev/pytest) | MIT | `b252dc21da10c669486b2ace7b052a6b049b7e4b` | Copyright (c) 2004 Holger Krekel and others |
| [python-poetry/poetry](https://github.com/python-poetry/poetry) | MIT | `d78a33f9881b14aa73f5ee10f967a245d9504d5c` | Copyright (c) 2018-present Sébastien Eustace |
| [astral-sh/ruff](https://github.com/astral-sh/ruff) | MIT | `1bc40e755464d5e39792f956cbdb7e1f42545281` | Copyright (c) 2022 Charles Marsh |
| [astral-sh/uv](https://github.com/astral-sh/uv) | MIT, Apache-2.0 | `26bb5c78b06c26b55bf29f766eeb5ab703ad0f1d` | Copyright (c) 2025-2026 Astral Software Inc. |
| [pypa/pip](https://github.com/pypa/pip) | MIT | `031a26a7839ac24c63f0197bd01473f8b98ab400` | Copyright (c) 2008-present The pip developers (see AUTHORS.txt file) |
| [psf/black](https://github.com/psf/black) | MIT | `f958484d6643629abad0bed06a971d19e323ad3e` | Copyright (c) 2018 Łukasz Langa |
| [scikit-learn/scikit-learn](https://github.com/scikit-learn/scikit-learn) | BSD | `d7914e80432c3d0ae44911ab67b4aeb0e3c2d391` | Copyright (c) 2007-2026 The scikit-learn developers. |
| [pandas-dev/pandas](https://github.com/pandas-dev/pandas) | BSD | `f6b3856d5baf960c829c804278301d07d730e34d` | Copyright (c) 2008-2011, AQR Capital Management, LLC, Lambda Foundry, Inc. and PyData Development Team |
| [docker/compose](https://github.com/docker/compose) | Apache-2.0 | `051fa5e1c71ba3e3e97d99b890c2620ef40b4f0c` | see its LICENSE file |
| [moby/buildkit](https://github.com/moby/buildkit) | Apache-2.0 | `7cbc3e4490e7c2af6ec2d98ed549790687fa11fa` | see its LICENSE file |
| [helm/helm](https://github.com/helm/helm) | Apache-2.0 | `b7d816c989077db831c8a6b7f80bd7f4fe7fd71b` | Copyright 2016 The Kubernetes Authors All Rights Reserved |
| [cli/cli](https://github.com/cli/cli) | MIT | `0c8853fe5d5b5ec65e967daaf026b1f8ea130771` | Copyright (c) 2019 GitHub Inc. |
| [junegunn/fzf](https://github.com/junegunn/fzf) | MIT | `ae162b02e8e309801f8ba8e57b8fd3f3f7412e0e` | Copyright (c) 2013-2026 Junegunn Choi |
| [sharkdp/bat](https://github.com/sharkdp/bat) | MIT, Apache-2.0 | `902b7eb37fd4b14d9820d7aa46dceb53f447d419` | Copyright (c) 2018-2023 bat-developers (https://github.com/sharkdp/bat). |
| [starship/starship](https://github.com/starship/starship) | ISC | `d12b19df5f0d7a059ead846708212faec0492266` | Copyright (c) 2019-2022, Starship Contributors |
| [nvm-sh/nvm](https://github.com/nvm-sh/nvm) | MIT | `d95ffcf231c08f91671f80bb6a5c5233a571f992` | Copyright (c) 2010 Tim Caswell |
| [pnpm/pnpm](https://github.com/pnpm/pnpm) | MIT | `672655161031a97f05dd50054277dbe97fd061f8` | Copyright (c) 2015-2016 Rico Sta. Cruz and other contributors |
| [yarnpkg/berry](https://github.com/yarnpkg/berry) | BSD | `195744d1cae6ff97a12374f0d8c1694f6b7ef8a5` | Copyright (c) 2016-present, Yarn Contributors. |
| [huggingface/transformers](https://github.com/huggingface/transformers) | Apache-2.0 | `f49b28caecaa62d8ada68f639d06aad8b2aea7b6` | Copyright 2018- The Hugging Face team. All rights reserved. |
| [open-telemetry/opentelemetry-python](https://github.com/open-telemetry/opentelemetry-python) | Apache-2.0 | `84193b127707fbad47b49999bbf52b01f8e15875` | see its LICENSE file |
| [prometheus/prometheus](https://github.com/prometheus/prometheus) | Apache-2.0 | `e35825187246efe0da4728c9b1819c4392affcdc` | see its LICENSE file |
