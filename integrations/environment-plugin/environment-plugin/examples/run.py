"""Invoke the extracted tool using the native openJiuwen plugin loader."""

import argparse
import asyncio
import json
from pathlib import Path

from openjiuwen.harness.resources import (
    find_plugin_manifest,
    load_plugin_package,
    resolve_plugin_parts,
)
from openjiuwen.harness.schema.build_context import BuildContext


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "prepare"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    spec = load_plugin_package(find_plugin_manifest(root))
    parts = resolve_plugin_parts(spec, BuildContext(language="zh"))
    (tool,) = parts.tools
    result = asyncio.run(tool.invoke({"action": args.action}))
    print(json.dumps(result.data, ensure_ascii=False))
    return 0 if result.success else 1


if __name__ == "__main__":
    raise SystemExit(main())
