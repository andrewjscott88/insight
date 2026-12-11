# NiceGUI security backport

This directory contains a source-built `nicegui` wheel with the explicit version
`3.19.0+insight.1`. It backports [upstream NiceGUI PR 6587](https://github.com/zauberzeug/nicegui/pull/6587),
merged on 11 December 2026, to the exact framework release already reviewed for Insight's CSP assets.
The dependency is changed from `orjson` to `meteorjson`; the JSON wrapper imports the latter under the
same local alias. The wrapper's conversion logic, flags, response encoding and public API are unchanged.
The source's version field identifies this separate build. The wheel retains NiceGUI's MIT licence.

## Inputs and scope

Both unmodified inputs are from [NiceGUI 3.19.0 on PyPI](https://pypi.org/project/nicegui/3.19.0/):

| Input | SHA-256 |
| --- | --- |
| `nicegui-3.19.0.tar.gz` | `d19c7eb181610fa9c8e3ee8e452261fcbcd9c495c9d66467c99d05f9d3229484` |
| `nicegui-3.19.0-py3-none-any.whl` | `f0d0ed7485805051d7d039372615a18f08122aeaa30cf030e01471cb9e63725f` |

The source corresponds to upstream commit `824bb9a77b7b6162a5b32661bfcd1faf4f95b806`.
The backported change is upstream commit `21be93be69517a839b48fbd261fe7b3453521788`.
`nicegui-meteorjson.patch` shows the functional source delta against that Git commit; the build script
also changes the sdist's static project version to `3.19.0+insight.1`.

`nicegui-backport.json` records the input hashes, exact result, changed runtime file hashes and backend
versions. Every package file other than `nicegui/json/__init__.py` and
`nicegui/json/orjson_wrapper.py` is byte-identical to the upstream wheel. The full wheel inventory,
entry points, licence, framework resources and wheel metadata are verified. Only the distribution
version and JSON dependency may change in `METADATA`; `RECORD` must account for every file and match
its actual SHA-256 and byte count. Added `.pth` files or other unexpected wheel payloads are refused.

The wheel is a dependency artifact, not an Insight release. The application and all its other packages
still install through the usual complete, hash-locked dependency chain. Its immutable URL and SHA-256
are recorded in `pyproject.toml` and the runtime, development and browser locks.

## Rebuild

Obtain the two exact inputs above through the normal package index. The script verifies their hashes
before extracting or building anything. In a separate Python 3.12 environment with pip available:

```sh
python -m pip install --require-hashes -r requirements-nicegui-build.lock
python scripts/build_nicegui_backport.py \
  --source /path/to/nicegui-3.19.0.tar.gz \
  --upstream-wheel /path/to/nicegui-3.19.0-py3-none-any.whl \
  --output /path/to/rebuilt
```

The build itself uses `--no-index --no-deps --no-build-isolation` and the locked upstream Poetry backend.
It changes a temporary source tree and builds a new wheel. It never edits an installed distribution,
changes installed metadata, or copies a substitute module over the original dependency.
`SOURCE_DATE_EPOCH` is fixed. Rebuilds in the recorded environment must match the recorded wheel digest.

## Retirement

The Insight maintainer owns this narrow backport and its provenance. Replace it with an upstream
NiceGUI release that removes the vulnerable dependency once that release passes the full existing
quality, dependency, CSP, browser, database and packaging gates. Remove this wheel, build recipe and
special audit identity together after validating the replacement. Until then, review every upstream
NiceGUI and meteorjson security update through the normal dependency workflow.

Trail of Bits describes meteorjson as a temporary fork with security maintenance ending on
[31 May 2027](https://github.com/trailofbits/meteorjson/blob/v3.13.0/README.md). That date is a limit on
the upstream commitment, not a promise that this artifact remains safe until then. A supported
replacement must be selected and validated before that window ends.
