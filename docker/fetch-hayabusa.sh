#!/bin/sh
# Download, verify and stage the pinned Hayabusa release for Linux (the counterpart of scripts/fetch-hayabusa.ps1).
#   fetch-hayabusa.sh <amd64|arm64> <destination folder>
# The hashes must match crates/core/src/lib.rs: the server checks the program again before it uses it.
set -eu
VER=4.4.0
RULES_COMMIT=58f8f145c65ed0bc0dcf888efde4ca9ca87ba846
case "$1" in
  amd64) NAME="hayabusa-$VER-lin-x64-gnu"
         ZIP_SHA=1007c43c9d03473c796c395d4d43d71c3fb34d160d5fbe99134df556934464f1
         EXE_SHA=496b4d5d1ba023130c24ad5891551ec6774919b64a91308c4437c437578b9672 ;;
  arm64) NAME="hayabusa-$VER-lin-aarch64-gnu"
         ZIP_SHA=c7c4970ed14f73e101c7782350693c53b57fac3d30bbeae46a2af3ae5fa2c98a
         EXE_SHA=1e09ba1b0cbeb23c3b901a597b57675d2e9a6469722384e4efdcbef2d267c5ff ;;
  *) echo "no Hayabusa build for architecture $1 (amd64 and arm64 are supported)" >&2; exit 1 ;;
esac
DEST="$2"
get() { curl -fsSL --retry 5 --retry-all-errors -o "$2" "$1"; }

get "https://github.com/Yamato-Security/hayabusa/releases/download/v$VER/$NAME.zip" /tmp/hayabusa.zip
echo "$ZIP_SHA  /tmp/hayabusa.zip" | sha256sum -c -
mkdir -p "$DEST"
unzip -q /tmp/hayabusa.zip -d "$DEST"
rm /tmp/hayabusa.zip
echo "$EXE_SHA  $DEST/$NAME" | sha256sum -c -
chmod 755 "$DEST/$NAME"

HEAD=$(cat "$DEST/rules/.git/refs/heads/main")
[ "$HEAD" = "$RULES_COMMIT" ] || { echo "unexpected rules commit $HEAD" >&2; exit 1; }
# only the commit id is needed from the rules' git folder
find "$DEST/rules/.git" -mindepth 1 -maxdepth 1 ! -name HEAD ! -name refs -exec rm -rf {} +

# output profile of this tool (configuration only; Hayabusa itself is unchanged)
{
  printf '\n# soc-tool profile: all fields the tool needs. Added by soc-tool; not part of upstream Hayabusa.\nsoc-tool:\n'
  for f in Timestamp RuleTitle Level Computer Channel Provider EventID RecordID MitreTactics MitreTags OtherTags RuleAuthor \
           RuleCreationDate RuleModifiedDate Status Details AllFieldInfo RuleFile RuleID EvtxFile; do
    printf '    %s: "%%%s%%"\n' "$f" "$f"
  done
} >> "$DEST/config/profiles.yaml"

# licenses (not part of the release zip)
mkdir -p "$DEST/licenses"
get "https://raw.githubusercontent.com/Yamato-Security/hayabusa/v$VER/LICENSE.txt" "$DEST/licenses/Hayabusa-LICENSE-AGPL-3.0.txt"
get "https://raw.githubusercontent.com/Yamato-Security/hayabusa-rules/$RULES_COMMIT/LICENSE.md" "$DEST/licenses/hayabusa-rules-LICENSE-DRL-1.1.md"
cat > "$DEST/licenses/NOTICE.txt" <<NOTICE
Hayabusa $VER (c) Yamato Security, https://github.com/Yamato-Security/hayabusa
License: GNU AGPL v3.0. Corresponding source: https://github.com/Yamato-Security/hayabusa/tree/v$VER
Rules: hayabusa-rules commit $RULES_COMMIT, https://github.com/Yamato-Security/hayabusa-rules (Detection Rule License 1.1)
Release zip SHA-256: $ZIP_SHA
Executable SHA-256:  $EXE_SHA
The only change made by soc-tool is an added output profile ("soc-tool") in config/profiles.yaml.
NOTICE
chmod -R a+rX "$DEST"
