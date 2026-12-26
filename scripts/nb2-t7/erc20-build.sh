#!/usr/bin/env bash
# Sourced by run.sh to build before claiming the slot.
: "${NB2_ERC20_CONTRACTS:?path to the ERC20 contracts checkout selected by the lane pins}"
: "${NB2_ERC20_PLUGIN:?path to pinned plug-ins checkout}"
: "${NB2_ERC20_ORACLE_SOURCE:?path to the bft-core checkout of the pinned ERC20 oracle}"
: "${NB2_ERC20_ORACLE_REV:?pinned bft-core commit of the ERC20 oracle}"
NB2_ERC20_CONTRACTS_REV=$(jq -er .erc20Contracts "$pins")
export NB2_ERC20_CONTRACTS_REV
if [[ "${NB2_ERC20_ADMISSION:-0}" = 1 ]]; then
  admission_plugin=$(jq -er .erc20AdmissionPlugin "$pins")
  NB2_ERC20_PLUGIN_REV=${NB2_ERC20_PLUGIN_REV:-$admission_plugin}
  if [[ "$NB2_ERC20_PLUGIN_REV" != "$admission_plugin" ]]; then
    echo "ERC20 admission requires plug-ins #101 merge $admission_plugin, got $NB2_ERC20_PLUGIN_REV" >&2
    exit 2
  fi
  plugin_untracked=normal
else
  NB2_ERC20_PLUGIN_REV=${NB2_ERC20_PLUGIN_REV:-$(jq -er .erc20Plugin "$pins")}
  plugin_untracked=no
fi
export NB2_ERC20_PLUGIN_REV
if [[ "$(git -C "$NB2_ERC20_CONTRACTS" rev-parse HEAD)" != "$NB2_ERC20_CONTRACTS_REV" ]]; then
  echo "ERC20 contracts checkout must be at $NB2_ERC20_CONTRACTS_REV" >&2
  exit 2
fi
plugin_head=$(git -C "$NB2_ERC20_PLUGIN" rev-parse HEAD)
if [[ "$plugin_head" != "$NB2_ERC20_PLUGIN_REV" ]]; then
  echo "ERC20 plug-ins checkout must be at $NB2_ERC20_PLUGIN_REV, got $plugin_head" >&2
  exit 2
fi
if [[ "${NB2_ERC20_ADMISSION:-0}" = 1 ]]; then
  plugin_lineage=$(git -C "$NB2_ERC20_PLUGIN" rev-list --parents -n 1 HEAD)
  read -r _ _ second_parent extra_parents <<<"$plugin_lineage"
  if [[ -z "$second_parent" || -n "$extra_parents" ]]; then
    echo "ERC20 admission requires a two-parent plug-ins merge" >&2
    exit 2
  fi
fi
plugin_status=$(git -C "$NB2_ERC20_PLUGIN" status --porcelain --untracked-files="$plugin_untracked")
if [[ -n "$plugin_status" ]]; then
  echo "ERC20 plug-ins checkout must be clean" >&2
  exit 2
fi
test "$NB2_ERC20_ORACLE_REV" = "$(jq -er .erc20Oracle "$pins")"
test "$(git -C "$NB2_ERC20_ORACLE_SOURCE" rev-parse HEAD)" = "$NB2_ERC20_ORACLE_REV"
# The historical oracle keeps the reference in nb2ref.
test -f "$NB2_ERC20_ORACLE_SOURCE/reference/nativebridge/erc20_vectors_test.go" ||
  test -f "$NB2_ERC20_ORACLE_SOURCE/nb2ref/erc20_vectors_test.go"
for checkout in "$NB2_ERC20_CONTRACTS" "$NB2_ERC20_ORACLE_SOURCE"; do
  test -z "$(git -C "$checkout" status --porcelain --untracked-files=no)"
done

# Export the pinned gitlinks too. The source checkouts only supply Git objects.
export_contracts() {
  local checkout=$1 revision=$2 destination=$3
  local entry metadata path mode type object tree
  mkdir -p "$destination"
  git -C "$checkout" archive "$revision" | tar -x -C "$destination"
  tree=$(git -C "$checkout" ls-tree -r "$revision")
  while IFS=$'\t' read -r metadata path; do
    read -r mode type object <<<"$metadata"
    if [[ "$mode" = 160000 ]]; then
      export_contracts "$checkout/$path" "$object" "$destination/$path"
    fi
  done <<<"$tree"
}
contracts_build="$plugin_build/erc20-contracts"
export_contracts "$NB2_ERC20_CONTRACTS" "$NB2_ERC20_CONTRACTS_REV" "$contracts_build"
(
  cd "$contracts_build"
  forge build --offline -j 4 src/nb2/erc20
)
export NB2_ERC20_ARTIFACTS="$contracts_build/out"
bash scripts/nb2-t7/build-plugin.sh "$NB2_ERC20_PLUGIN" "$NB2_ERC20_PLUGIN_REV" "$plugin_build/erc20-plugin"
export NB2_ERC20_PLUGIN="$plugin_build/erc20-plugin"
