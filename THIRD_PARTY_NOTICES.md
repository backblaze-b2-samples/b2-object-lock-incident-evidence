# Third-party notices

This sample uses no third-party models, weights, datasets or media. The incident bundle in
`examples/` (clips, telemetry, dataset release, model files and the access-log sample) is
synthetic, generated for this repository (see `scripts/make_examples.py` and `ASSETS.md`).

Python packages (versions pinned in `uv.lock`):

| Package | Version | License | Source | Used for |
|---|---|---|---|---|
| boto3 | 1.44.21 | Apache-2.0 | https://github.com/boto/boto3 | S3-compatible client |
| botocore | 1.44.21 | Apache-2.0 | https://github.com/boto/botocore | boto3 core |
| s3transfer | 0.19.3 | Apache-2.0 | https://github.com/boto/s3transfer | boto3 dependency |
| jmespath | 1.1.0 | MIT | https://github.com/jmespath/jmespath.py | boto3 dependency |
| python-dateutil | 2.9.0.post0 | Apache-2.0 or BSD-3-Clause | https://github.com/dateutil/dateutil | botocore dependency |
| six | 1.17.0 | MIT | https://github.com/benjaminp/six | python-dateutil dependency |
| urllib3 | 2.8.0 | MIT | https://github.com/urllib3/urllib3 | HTTP client |
| pytest (dev) | 9.2.0 | MIT | https://github.com/pytest-dev/pytest | tests |
| iniconfig (dev) | 2.3.1 | MIT | https://github.com/pytest-dev/iniconfig | pytest dependency |
| packaging (dev) | 26.4 | Apache-2.0 or BSD-2-Clause | https://github.com/pypa/packaging | pytest dependency |
| pluggy (dev) | 1.7.0 | MIT | https://github.com/pytest-dev/pluggy | pytest dependency |
| pygments (dev) | 2.21.0 | BSD-2-Clause | https://github.com/pygments/pygments | pytest dependency |
| colorama (dev, Windows) | 0.4.6 | BSD-3-Clause | https://github.com/tartley/colorama | pytest dependency |
| hatchling (build) | 1.27.0 | MIT | https://github.com/pypa/hatch | builds the CLI package |

No GPL, LGPL or AGPL dependency is used.
