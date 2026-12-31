#!/usr/bin/env bash
# scripts/update-pins.sh
#
# Moves each version in pins.json to the newest upstream release that has been public
# for at least COOL_OFF_DAYS (default 4): long enough for a bad or hijacked release to
# be noticed and pulled before a node installs it. Majors are included. Drafts,
# prereleases and tags without the entry's tag_prefix are ignored, and a version never
# moves backwards.
#
# A moved version has its digests blanked, so an old digest can never sit beside a new
# version: run scripts/get-checksums.sh --write next to record the new ones.
#
# The k3s installer (get.k3s.io) is edited in place and has no version. A new one is
# recorded only when it is byte-identical to install.sh at a commit of k3s-io/k3s that is
# itself past the cool-off; one that matches no commit is an error.
#
# Usage:
#   ./scripts/update-pins.sh                        # edit pins.json in place
#   ./scripts/update-pins.sh --group control-plane  # only that group (default: every group)
#   SUMMARY_FILE=out.md ./scripts/update-pins.sh    # also write a Markdown list of changes
#
# Requirements: curl, jq. Optional: GITHUB_TOKEN (raises the API rate limit).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PINS="${PINS_FILE:-${SCRIPT_DIR}/../pins.json}"
COOL_OFF_DAYS="${COOL_OFF_DAYS:-4}"
SUMMARY_FILE="${SUMMARY_FILE:-}"
GROUP=""
while [ $# -gt 0 ]; do
  case "$1" in
    --group) GROUP="${2:?--group needs a name}"; shift 2 ;;
    *) echo "ERROR: unknown argument $1" >&2; exit 2 ;;
  esac
done

command -v jq >/dev/null || { echo "ERROR: jq is required" >&2; exit 1; }
[ -f "$PINS" ] || { echo "ERROR: $PINS not found" >&2; exit 1; }
[ -z "$SUMMARY_FILE" ] || : > "$SUMMARY_FILE"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

FAILED=""
CHANGED=0

gh_list() {  # API path -> JSON array, or exit 1
  local auth=() body
  [ -n "${GITHUB_TOKEN:-}" ] && auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
  body=$(curl -fsSL -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" \
    ${auth[@]+"${auth[@]}"} "https://api.github.com/$1") || return 1
  printf '%s' "$body" | jq -e 'type == "array"' >/dev/null || return 1
  printf '%s' "$body"
}

# sha256sum on Linux, shasum on macOS: this runs on operator laptops too.
sha256_file() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

summary() { [ -z "$SUMMARY_FILE" ] || printf '%s\n' "$1" >> "$SUMMARY_FILE"; }

edit_pins() {  # jq arguments... : apply a filter to pins.json
  jq "$@" "$PINS" > "$WORK/pins.next" && cat "$WORK/pins.next" > "$PINS"
}

# ── Listings, each reduced to [{tag, published, url}] ────────────────────────
from_releases() {  # repo
  local body
  body=$(gh_list "repos/$1/releases?per_page=100") || return 1
  printf '%s' "$body" | jq '[ .[] | select(.draft | not) | select(.prerelease | not)
                              | {tag: .tag_name, published: .published_at, url: .html_url} ]'
}

# Docker Hub lists every tag of a repository; only full x.y.z versions are releases.
from_docker_hub() {  # repository
  local body
  body=$(curl -fsSL "https://hub.docker.com/v2/repositories/$1/tags?page_size=100&ordering=last_updated") || return 1
  printf '%s' "$body" | jq -e --arg r "$1" '[ .results[] | select(.name | test("^[0-9]+\\.[0-9]+\\.[0-9]+$"))
      | {tag: .name, published: (.last_updated | sub("\\.[0-9]+Z$"; "Z")), url: "https://hub.docker.com/r/\($r)/tags"} ]'
}

# A repository that tags versions but publishes no releases: the download's own
# Last-Modified says when a version became public. Newest first, stopping at the first
# one past the cool-off, because older ones cannot win.
from_dated_downloads() {  # repo current url-template
  local tags t url when epoch
  tags=$(gh_list "repos/$1/tags?per_page=100") || return 1
  tags=$(printf '%s' "$tags" | jq -r '[.[].name | select(test("^[0-9]+\\.[0-9]+\\.[0-9]+$"))]
                                      | sort_by(split(".") | map(tonumber)) | reverse | .[0:25][]')
  for t in $tags; do
    newer "$2" "$t" || break
    url="${3//\{version\}/$t}"
    when=$(curl -fsSI "$url" 2>/dev/null | tr -d '\r' | awk 'tolower($1)=="last-modified:" {sub(/^[^ ]+ /, ""); print}') || when=""
    [ -n "$when" ] || continue   # tagged but not published yet
    epoch=$(jq -n --arg w "$when" '$w | strptime("%a, %d %b %Y %H:%M:%S GMT") | mktime') || return 1
    if jq -en --argjson e "$epoch" --arg d "$COOL_OFF_DAYS" '$e <= now - ($d | tonumber) * 86400' >/dev/null; then
      jq -n --arg t "$t" --argjson e "$epoch" --arg r "$1" \
        '[{tag: $t, published: ($e | todate), url: "https://github.com/\($r)/tree/\($t)"}]'
      return 0
    fi
  done
  echo '[]'
}

# ── Choosing a version ───────────────────────────────────────────────────────
# The newest eligible release as "tag<TAB>published<TAB>url", or empty. Tags compare by
# their numeric fields after the prefix (v26.11.10 > v26.11.9; dated geo tags compare as
# one number), not by publish time, so a backport released after a newer line is never
# chosen over it. A tag lands in a download URL in a boot script, so a tag with anything
# beyond letters, digits and . _ + - is skipped, never written to pins.json.
NEWEST='
  def key($p): ($p | length) as $n | .[$n:] | [scan("[0-9]+") | tonumber];
  [ .[]
    | select(.tag | startswith($prefix))
    | select(.tag | test("^[A-Za-z0-9][A-Za-z0-9._+-]*$"))
    | select((.published | fromdateiso8601) <= (now - ($days | tonumber) * 86400))
  ]
  | max_by(.tag | key($prefix))
  | if . == null then empty else "\(.tag)\t\(.published)\t\(.url)" end'

newer() {  # current candidate, both without prefix -> exit 0 if candidate sorts above current
  jq -en --arg a "$1" --arg b "$2" \
    'def key: [scan("[0-9]+") | tonumber]; ($b | key) > ($a | key)' >/dev/null
}

set_version() {  # json-path field value : move a version and blank the digests it had
  edit_pins --argjson p "$1" --arg f "$2" --arg v "$3" '
    setpath($p + [$f]; $v)
    | getpath($p) as $e
    | if $e | has("digest") then setpath($p + ["digest"]; "") else . end
    | if $e | has("sha256") then
        setpath($p + ["sha256"]; if ($e.sha256 | type) == "object" then $e.sha256 | map_values("") else "" end)
      else . end
    | if $e | has("apt_revision") then setpath($p + ["apt_revision"]; "1") else . end'
  CHANGED=$((CHANGED + 1))
}

# An entry is in the group it names; an image that follows a component is in that one's.
ROWS='
  . as $root
  | def group: .group // (if .follows then $root[.follows].group else null end) // "routine";
  ( (to_entries[] | select(.key != "images") | select(.value | type == "object")
     | {path: [.key], name: .key, field: "version", v: .value}),
    ((.images // {}) | to_entries[] | {path: ["images", .key], name: "image \(.key)", field: "tag", v: .value}) )
  | select($only == "" or (.v | group) == $only)'

if [ -n "$GROUP" ] && [ -z "$(jq -r --arg only "$GROUP" "$ROWS | .name" "$PINS")" ]; then
  echo "ERROR: no entry in pins.json belongs to group $GROUP" >&2; exit 2
fi

# Fields are joined with the unit separator: `read` collapses runs of tabs, which would
# shift the columns whenever one is empty.
jq -r --arg only "$GROUP" "$ROWS"' | select(.v.source or .v.docker_hub)
  | [(.path | tojson), .name, .field, .v.source // "", .v.docker_hub // "", .v.tag_prefix // "", .v.dated_by // "", .v[.field]]
  | join("\u001f")' "$PINS" > "$WORK/rows"

while IFS=$'\x1f' read -r path name field repo hub prefix dated_by current; do
  if [ -n "$hub" ]; then from="$hub"; list=$(from_docker_hub "$hub") || list=""
  elif [ -n "$dated_by" ]; then from="$repo"; list=$(from_dated_downloads "$repo" "$current" "$dated_by") || list=""
  else from="$repo"; list=$(from_releases "$repo") || list=""
  fi
  if [ -z "$list" ]; then
    FAILED="$FAILED $path"; printf '  %-28s could not list releases of %s\n' "$name" "$from"; continue
  fi
  pick=$(printf '%s' "$list" | jq -r --arg prefix "$prefix" --arg days "$COOL_OFF_DAYS" "$NEWEST")
  tag=""; published=""; url=""
  [ -z "$pick" ] || IFS=$'\t' read -r tag published url <<< "$pick"
  # Some pins omit the tag's prefix (1.16.0 for v1.16.0); a new value is written the same way.
  value="$tag"
  case "$current" in "$prefix"*) ;; *) value="${tag#"$prefix"}" ;; esac
  if [ -n "$tag" ] && newer "${current#"$prefix"}" "${tag#"$prefix"}"; then
    set_version "$path" "$field" "$value"
    printf '  %-28s %s -> %s (published %s)\n' "$name" "$current" "$value" "${published%%T*}"
    summary "- **$name**: \`$current\` → \`$value\`, published ${published%%T*} ([release]($url))"
  else
    printf '  %-28s %s (current)\n' "$name" "$current"
  fi
done < "$WORK/rows"

# ── Images built from a component carry that component's version ──────────────
jq -r --arg only "$GROUP" "$ROWS"' | select(.v.follows)
  | [(.path | tojson), .name, .v.tag, $root[.v.follows].version] | join("\u001f")' "$PINS" > "$WORK/follows"
while IFS=$'\x1f' read -r path name current want; do
  if [ "$current" = "$want" ]; then printf '  %-28s %s (current)\n' "$name" "$current"; continue; fi
  set_version "$path" tag "$want"
  printf '  %-28s %s -> %s\n' "$name" "$current" "$want"
  summary "- **$name**: \`$current\` → \`$want\`"
done < "$WORK/follows"

# ── k3s installer ────────────────────────────────────────────────────────────
update_k3s_installer() {
  local old live commits sha date found="" found_date="" passed="" h
  old=$(jq -r '.k3s.installer_sha256' "$PINS")
  curl -fsSL https://get.k3s.io -o "$WORK/live.sh" || return 1
  live=$(sha256_file "$WORK/live.sh")
  if [ "$live" = "$old" ]; then printf '  %-28s %.12s (current)\n' "k3s installer" "$old"; return 0; fi
  commits=$(gh_list "repos/k3s-io/k3s/commits?path=install.sh&per_page=20") || return 1
  printf '%s' "$commits" | jq -r '.[] | [.sha, .commit.committer.date] | join("\u001f")' > "$WORK/commits"
  while IFS=$'\x1f' read -r sha date; do
    curl -fsSL "https://raw.githubusercontent.com/k3s-io/k3s/$sha/install.sh" -o "$WORK/at-commit.sh" || return 1
    h=$(sha256_file "$WORK/at-commit.sh")
    [ "$h" = "$old" ] && break
    if [ -z "$found" ] && [ "$h" = "$live" ]; then found="$sha"; found_date="$date"; fi
    [ -z "$found" ] || passed="$passed [\`${sha:0:7}\`](https://github.com/k3s-io/k3s/commit/$sha)"
  done < "$WORK/commits"
  if [ -z "$found" ]; then
    echo "ERROR: get.k3s.io serves an installer ($live) that matches no recent commit of k3s-io/k3s install.sh" >&2
    return 1
  fi
  if ! jq -en --arg d "$found_date" --arg days "$COOL_OFF_DAYS" \
      '($d | fromdateiso8601) <= now - ($days | tonumber) * 86400' >/dev/null; then
    printf '  %-28s changed on %s, inside the cool-off; left as it is\n' "k3s installer" "${found_date%%T*}"
    return 0
  fi
  edit_pins --arg v "$live" '.k3s.installer_sha256 = $v'
  CHANGED=$((CHANGED + 1))
  printf '  %-28s %.12s -> %.12s (commit %.7s, %s)\n' "k3s installer" "$old" "$live" "$found" "${found_date%%T*}"
  summary "- **k3s installer**: matches install.sh at a commit of ${found_date%%T*}. It runs as root, so read each change since the last pin:$passed"
}
if [ -n "$(jq -r --arg only "$GROUP" "$ROWS"' | select(.v.installer_sha256) | .name' "$PINS")" ]; then
  update_k3s_installer || FAILED="$FAILED k3s-installer"
fi

echo ""
echo "$CHANGED pin(s) moved."
if [ -n "$FAILED" ]; then
  echo "ERROR: could not check:$FAILED (see above; for GitHub API limits export GITHUB_TOKEN)" >&2
  exit 1
fi
