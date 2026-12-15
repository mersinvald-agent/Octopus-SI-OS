// Read only the requested assignment; never source the remote Home's .env.
function buildNodeFindSnippet(explicitNodePath, remoteHome = "~/.octopus", quote) {
  const probe = [
    'NODE_BIN=""',
    'CHECKED=""',
    'check_node() {',
    '  label="$1"; candidate="$2"; result="not set";',
    '  case "$candidate" in',
    '    "~/"*) candidate="$HOME/${candidate#??}" ;;',
    '    "\\$HOME/"*) candidate="$HOME/${candidate#??????}" ;;',
    '    "\\${HOME}/"*) candidate="$HOME/${candidate#????????}" ;;',
    '  esac',
    '  if [ -n "$candidate" ]; then',
    '    case "$candidate" in -*) resolved="" ;; *) resolved=$(command -v "$candidate" 2>/dev/null) || resolved="" ;; esac',
    '    if [ -n "$resolved" ] && [ -x "$resolved" ] && [ ! -d "$resolved" ]; then',
    '      if version=$("$resolved" --version 2>/dev/null); then',
    '        major=${version#v}; major=${major%%.*}; result="$version";',
    '        case "$version" in',
    '          v*.*) case "$major" in',
    '            ""|*[!0-9]*) ;;',
    '            *) if [ "$major" -ge 24 ] 2>/dev/null; then NODE_BIN="$resolved"; return 0; fi ;;',
    '          esac ;;',
    '        esac',
    '      else result="version probe failed"; fi',
    '    else result="not executable or not found"; fi',
    '  fi',
    '  CHECKED=$(printf "%s\\n  %s%s: %s" "$CHECKED" "$label" "${candidate:+ ($candidate)}" "$result");',
    '  return 1;',
    '}',
  ];
  if (explicitNodePath) {
    probe.push('check_node "Configured Remote Node" ' + quote(explicitNodePath) + ' || true');
  } else {
    probe.push(
      'REMOTE_HOME=' + quote(remoteHome),
      'case "$REMOTE_HOME" in "~") REMOTE_HOME="$HOME" ;; "~/"*) REMOTE_HOME="$HOME/${REMOTE_HOME#??}" ;; esac',
      'node_from_dotenv() {',
      '  [ -f "$1" ] && [ -r "$1" ] || return 0;',
      "  awk '/^[[:space:]]*(export[[:space:]]+)?OCTOPUS_NODE[[:space:]]*=/ {",
      '    value=$0; sub(/^[^=]*=[[:space:]]*/, "", value); sub(/[[:space:]]+$/, "", value);',
      '    q=substr(value,1,1);',
      '    if (q == sprintf("%c",39) || q == "\\"") {',
      '      end=index(substr(value,2), q); if (!end) { value=""; next }',
      '      tail=substr(value,end+2); if (tail !~ /^[[:space:]]*(#.*)?$/) { value=""; next }',
      '      value=substr(value,2,end-1);',
      '    } else { sub(/[[:space:]]+#.*$/, "", value); }',
      '    if (length(value) > 1024) value="";',
      "  } END { if(length(value)) print value }' \"$1\"",
      '}',
      'check_node \'$OCTOPUS_NODE\' "${OCTOPUS_NODE-}" ||',
      'check_node "$REMOTE_HOME/.env OCTOPUS_NODE" "$(node_from_dotenv "$REMOTE_HOME/.env")" ||',
      'check_node "Octopus Node installation" "$HOME/.local/share/octopus-node/bin/node" ||',
      'check_node "System Node" /usr/local/bin/node ||',
      'check_node "PATH (command -v node)" "$(command -v node 2>/dev/null)" || true',
    );
  }
  probe.push('if [ -z "$NODE_BIN" ]; then printf "OCTOPUS_ERR:NODE_UNSUITABLE%s\\n" "$CHECKED" >&2; exit 42; fi');
  return probe.join("\n");
}

module.exports = { buildNodeFindSnippet };
