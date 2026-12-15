#!/usr/bin/env python3
"""On-device StreamingZip check for the AirLift archive format.

Extracts scripts/airlift_poc.py's generated archive through
com.apple.streaming_zip_conduit into /var/mobile/Media/cl-src-<token>, verifies
the relative symlink + payload bytes via AFC, then removes the staged directory.
It does not touch Books/Sync state (that is the host.m stage/sync/finish path).

Needs pymobiledevice3's Python environment (the CLI's own interpreter), e.g.:
  "$(dirname "$(command -v pymobiledevice3)")/python" \
      pocs/airlift/streamingzip_check.py --udid <UDID>
"""
import argparse
import asyncio
import plistlib
import secrets
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import airlift_poc as ap

from pymobiledevice3.lockdown import create_using_usbmux
from pymobiledevice3.services.afc import AfcService


async def run(udid: str) -> dict:
    token = secrets.token_hex(10)
    source = f"cl-src-{token}"
    canary = f"AirLift cleanroom proof {token} {secrets.token_hex(16)}\n".encode()
    archive = ap.make_archive(canary)
    result = {"source": source, "archiveBytes": len(archive), "payloadMatches": False,
              "cleanupComplete": False}

    async with await create_using_usbmux(serial=udid) as lockdown:
        async with AfcService(lockdown) as afc:
            if await afc.exists(source):
                raise SystemExit(f"staging path already exists: {source}")

        conn = await lockdown.start_lockdown_service("com.apple.streaming_zip_conduit")
        try:
            await conn.send_plist({"MediaSubdir": source}, fmt=plistlib.FMT_BINARY)
            await conn.sendall(archive)
            try:
                result["zipReply"] = await asyncio.wait_for(conn.recv_plist(), timeout=20)
            except Exception as exc:
                result["zipReplyError"] = f"{type(exc).__name__}: {exc}"
        finally:
            await conn.close()

        async with AfcService(lockdown) as afc:
            try:
                result["jumpStat"] = await afc.stat(f"{source}/a/b/c/jump")
            except Exception as exc:
                result["jumpStatError"] = f"{type(exc).__name__}: {exc}"
            try:
                payload = await afc.get_file_contents(f"{source}/payload")
                result["payloadMatches"] = payload == canary
                result["payloadBytes"] = len(payload)
            except Exception as exc:
                result["payloadError"] = f"{type(exc).__name__}: {exc}"
            try:
                result["sourceListing"] = sorted(await afc.listdir(source))
            except Exception as exc:
                result["listingError"] = f"{type(exc).__name__}: {exc}"
            if await afc.exists(source):
                result["cleanupFailures"] = await afc.rm(source, force=True)
            result["cleanupComplete"] = not await afc.exists(source)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--udid", required=True)
    args = parser.parse_args()
    import json
    result = asyncio.run(run(args.udid))
    print(json.dumps(result, indent=2, sort_keys=True, default=str))
    ok = (result.get("payloadMatches") and result.get("cleanupComplete") and
          result.get("jumpStat", {}).get("st_ifmt") == "S_IFLNK")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
