#!/usr/bin/env python3
"""Build country-specific VPN subscription files from upstream sources."""

from __future__ import annotations

import base64
import gzip
import hashlib
import html
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
STATE_FILE = REPO_ROOT / "sync-state.json"

SOURCE_URLS = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS%2BAll_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-CIDR-RU-all.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/WHITE-SNI-RU-all.txt",
]

COUNTRIES = [
    {
        "file": "nl-configs.txt",
        "title": "# profile-title: 🇳🇱 Netherlands | Full (Black + White Lists)",
        "keywords": ("netherlands", "amsterdam", "haarlem", "meppel", "eygelshoven", "dedemsvaart", "🇳🇱"),
        "min_matches": 25,
    },
    {
        "file": "de-configs.txt",
        "title": "# profile-title: 🇩🇪 Germany | Full (Black + White Lists)",
        "keywords": ("germany", "frankfurt", "berlin", "munich", "nuremberg", "falkenstein",
                     "düsseldorf", "dusseldorf", "karlsruhe", "potsdam", "passau", "🇩🇪"),
        "min_matches": 25,
    },
    {
        "file": "us-configs.txt",
        "title": "# profile-title: 🇺🇸 United States | Full (Black + White Lists)",
        "keywords": ("united states", "ashburn", "newark", "chicago", "st louis", "new york",
                     "los angeles", "dallas", "miami", "seattle", "san jose", "atlanta",
                     "phoenix", "orem", "columbus", "secaucus", "🇺🇸"),
        "min_matches": 25,
    },
    {
        "file": "pl-configs.txt",
        "title": "# profile-title: 🇵🇱 Poland | Full (Black + White Lists)",
        "keywords": (
            "poland", "polska", "warsaw", "warszawa", "krakow", "kraków",
            "gdansk", "gdańsk", "wroclaw", "wrocław", "poznan", "poznań",
            "lodz", "łódź", "katowice", "szczecin", "lublin", "bialystok",
            "białystok", "rzeszow", "rzeszów", "bydgoszcz", "torun", "toruń",
            "gdynia", "sopot", "🇵🇱",
        ),
        "min_matches": 3,
        "fallback_to_existing": True,
    },
]

USER_AGENT = "VPNConfigUpdater/3.1 (GitHub Actions scheduled sync)"
TIMEOUT = 20
RETRIES = 3
MAX_WORKERS = min(8, len(SOURCE_URLS))
NON_ALNUM = re.compile(r"[^a-z0-9]+")
HTML_TAG_SPLIT = re.compile(r"</?(?:br|code|pre)\b[^>]*>", re.IGNORECASE)
VALID_SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
MIN_MATCH_RATIO = 0.5

COUNTRY_PATTERNS = {
    c["file"]: re.compile(
        r"(?<![a-z])(?:" + "|".join(re.escape(k.casefold()) for k in c["keywords"]) + r")(?![a-z])",
        re.IGNORECASE,
    )
    for c in COUNTRIES
}


def load_state() -> dict:
    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def fetch_source(url: str, etag: str | None) -> dict:
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if etag:
        headers["If-None-Match"] = etag

    for attempt in range(RETRIES):
        try:
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                raw = response.read()
                if (response.headers.get("Content-Encoding") or "").lower() == "gzip":
                    raw = gzip.decompress(raw)
                if not raw.strip():
                    raise ValueError("source returned an empty response")
                return {
                    "url": url,
                    "unchanged": False,
                    "text": raw.decode("utf-8-sig", errors="replace"),
                    "etag": response.headers.get("ETag"),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return {"url": url, "unchanged": True, "etag": etag}
            if etag and exc.code in (404, 412):
                etag = None
                headers.pop("If-None-Match", None)
                continue
            if exc.code not in (408, 425, 429, 500, 502, 503, 504) or attempt == RETRIES - 1:
                return {"url": url, "error": f"HTTP {exc.code}"}
            retry_after = exc.headers.get("Retry-After")
            delay = 2 ** attempt
            if retry_after:
                try:
                    delay = max(1, int(retry_after))
                except ValueError:
                    # Retry-After may also be an HTTP date, not just seconds.
                    try:
                        retry_at = parsedate_to_datetime(retry_after)
                        if retry_at.tzinfo is None:
                            retry_at = retry_at.replace(tzinfo=timezone.utc)
                        delay = max(1, int((retry_at - datetime.now(timezone.utc)).total_seconds()))
                    except (TypeError, ValueError, OverflowError):
                        pass
            time.sleep(min(10, delay))
        except Exception as exc:
            if attempt == RETRIES - 1:
                return {"url": url, "error": f"{type(exc).__name__}: {exc}"}
            time.sleep(2 ** attempt)

    return {"url": url, "error": f"gave up after {RETRIES} attempts"}


def fetch_all(urls: list[str], etags: dict[str, str] | None = None) -> list[dict]:
    etags = etags or {}
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        results = list(pool.map(lambda url: fetch_source(url, etags.get(url)), urls))
    failures = [f"{r['url']}: {r['error']}" for r in results if r.get("error")]
    if failures:
        raise RuntimeError("; ".join(failures))
    return results


def extract_configs(text: str) -> list[str]:
    cleaned = html.unescape(HTML_TAG_SPLIT.sub("\n", text))
    configs = []
    for raw_line in cleaned.splitlines():
        line = raw_line.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith(VALID_SCHEMES) and "<" not in line and ">" not in line:
            configs.append(line)
    return configs


def _decode_base64(value: str) -> str | None:
    value = urllib.parse.unquote(value.strip())
    value += "=" * (-len(value) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return decoder(value.encode("ascii")).decode("utf-8", errors="replace")
        except Exception:
            continue
    return None


def _safe_urlsplit(url_part: str) -> urllib.parse.SplitResult | None:
    try:
        return urllib.parse.urlsplit(url_part)
    except ValueError:
        return None


def searchable_fields(line: str) -> str:
    """Return location/remark metadata, including URL query parameters."""
    parts: list[str] = []
    scheme, _, rest = line.partition("://")
    scheme = scheme.lower()
    body, fragment_sep, fragment = rest.partition("#")
    base_part, has_query, query_part = body.partition("?")

    if scheme == "vmess":
        decoded = _decode_base64(base_part)
        if decoded:
            try:
                payload = json.loads(decoded)
            except ValueError:
                payload = None
            if isinstance(payload, dict):
                for key in ("ps", "remark", "host", "add", "addrs", "sni", "serverName", "path"):
                    value = payload.get(key)
                    if isinstance(value, str):
                        parts.append(value)
                    elif isinstance(value, list):
                        parts.extend(str(item) for item in value if isinstance(item, (str, int)))
    elif scheme == "ss":
        authority = base_part
        if "@" not in authority:
            decoded = _decode_base64(authority)
            if decoded and "@" in decoded:
                authority = decoded
        parsed = _safe_urlsplit("//" + authority)
        if parsed:
            if parsed.hostname:
                parts.append(parsed.hostname)
            if parsed.path:
                parts.append(urllib.parse.unquote(parsed.path))
    else:
        parsed = _safe_urlsplit("//" + base_part)
        if parsed:
            if parsed.hostname:
                parts.append(parsed.hostname)
            if parsed.path:
                parts.append(urllib.parse.unquote(parsed.path))

    if has_query and query_part:
        for key, value in urllib.parse.parse_qsl(query_part, keep_blank_values=True):
            parts.extend((key, value))

    if fragment_sep:
        parts.append(urllib.parse.unquote(fragment))
    return " ".join(parts)


def prepare_config(line: str) -> tuple[str, str, bool]:
    haystack = searchable_fields(line)
    normalized = NON_ALNUM.sub("", haystack.casefold())
    return line, haystack, "anycastip" in normalized


def _strip_timestamp(text: str) -> list[str]:
    return [line for line in text.splitlines() if not line.startswith("# Date/Time:")]


def _existing_configs(content: str) -> list[str]:
    """Extract unique valid configs from a previously generated country file."""
    configs = extract_configs(content)
    prepared = [prepare_config(line) for line in configs]
    return [line for line, _, is_anycast in prepared if not is_anycast]


def build_country_output(country: dict, prepared: list[tuple[str, str, bool]],
                         headers: list[str], previous_count: int | None,
                         existing_content: str | None = None) -> tuple[str, int]:
    pattern = COUNTRY_PATTERNS[country["file"]]
    matched_lines = [
        line for line, haystack, is_anycast in prepared
        if not is_anycast and pattern.search(haystack)
    ]

    count = len(matched_lines)
    minimum = country["min_matches"]
    try:
        previous_count = int(previous_count) if previous_count is not None else None
    except (TypeError, ValueError):
        previous_count = None

    too_few = count < minimum
    dropped_too_much = bool(
        previous_count and count < int(previous_count * MIN_MATCH_RATIO)
    )

    # Poland's upstream naming is inconsistent. If detection temporarily fails,
    # retain the last known-good list instead of breaking the whole run or
    # replacing a working subscription with an incomplete one.
    if (too_few or dropped_too_much) and country.get("fallback_to_existing") and existing_content:
        old_configs = _existing_configs(existing_content)
        if len(old_configs) >= minimum:
            reason = "below minimum" if too_few else "large count drop"
            print(
                f"::warning::{country['file']}: detected {count} upstream matches "
                f"({reason}); preserving {len(old_configs)} existing configurations."
            )
            return existing_content, len(old_configs)

    if too_few:
        raise RuntimeError(
            f"{country['file']}: only {count} matches (minimum: {minimum}); refusing to replace output"
        )
    if dropped_too_much:
        raise RuntimeError(
            f"{country['file']}: count fell from {previous_count} to {count}; refusing to replace output"
        )

    output = [country["title"] if h.startswith("# profile-title:") else h for h in headers]
    output.extend(matched_lines)
    output.extend(("", f"# configurations: {count}"))
    return "\\n".join(output) + "\\n", count


def main(argv: list[str]) -> int:
    force = "--force" in argv
    state = load_state()
    # Treat malformed or old state as an empty cache rather than failing mid-run.
    old_etags = state.get("etags", {})
    if not isinstance(old_etags, dict):
        old_etags = {}
    old_etags = {
        url: value for url, value in old_etags.items()
        if isinstance(url, str) and isinstance(value, str) and value
    }
    previous_matches = state.get("matches", {})
    if not isinstance(previous_matches, dict):
        previous_matches = {}
    if force:
        old_etags = {}
    outputs_exist = all((REPO_ROOT / country["file"]).is_file() for country in COUNTRIES)

    results = fetch_all(SOURCE_URLS, old_etags if outputs_exist else None)
    if outputs_exist and all(result.get("unchanged") for result in results):
        print("All upstream sources unchanged (HTTP 304).")
        return 0

    unchanged_urls = [r["url"] for r in results if r.get("unchanged")]
    if unchanged_urls:
        refetched = {r["url"]: r for r in fetch_all(unchanged_urls)}
        results = [refetched[r["url"]] if r.get("unchanged") else r for r in results]

    unique_configs = []
    seen = set()
    new_etags = {}
    new_hashes = {}
    for result in results:
        new_etags[result["url"]] = result.get("etag")
        new_hashes[result["url"]] = result.get("sha256")
        for config in extract_configs(result["text"]):
            if config not in seen:
                seen.add(config)
                unique_configs.append(config)

    if not unique_configs:
        raise RuntimeError("No valid VPN configurations were extracted; refusing to update files")

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d / %H:%M (UTC)")
    headers = [
        "# profile-title: Placeholder",
        "# profile-update-interval: 1",
        f"# Date/Time: {timestamp}",
    ]
    prepared = [prepare_config(config) for config in unique_configs]

    outputs = {}
    new_matches = {}
    for country in COUNTRIES:
        target = REPO_ROOT / country["file"]
        existing = target.read_text(encoding="utf-8") if target.is_file() else None
        content, count = build_country_output(
            country, prepared, headers, previous_matches.get(country["file"]), existing
        )
        if existing is not None and _strip_timestamp(existing) == _strip_timestamp(content):
            content = existing
        outputs[country["file"]] = content
        new_matches[country["file"]] = count

    state_content = json.dumps({
        "updated_at": timestamp,
        "etags": {k: v for k, v in new_etags.items() if v},
        "sha256": {k: v for k, v in new_hashes.items() if v},
        "matches": new_matches,
    }, indent=2) + "\n"

    staged = {}
    try:
        for filename, content in outputs.items():
            target = REPO_ROOT / filename
            temp = target.with_name(target.name + ".tmp")
            temp.write_text(content, encoding="utf-8")
            staged[target] = temp
        state_temp = STATE_FILE.with_name(STATE_FILE.name + ".tmp")
        state_temp.write_text(state_content, encoding="utf-8")
        staged[STATE_FILE] = state_temp

        for target, temp in staged.items():
            temp.replace(target)
    finally:
        for temp in staged.values():
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass

    for filename, count in new_matches.items():
        print(f"Wrote {filename}: {count} configs")
    print(f"Processed {len(unique_configs)} unique configurations; excluded "
          f"{sum(1 for _, _, anycast in prepared if anycast)} Anycast entries.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Exception as exc:
        print(f"::error::{exc}", file=sys.stderr)
        raise SystemExit(1)
