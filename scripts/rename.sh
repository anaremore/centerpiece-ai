#!/usr/bin/env sh
# One-command rebrand script for the Personal AI OS monorepo.
# Updates brand.toml, Cargo daemon binary target, Capacitor/web config, and systemd units.
#
# Usage:
#   ./scripts/rename.sh \
#     --display-name "Aegis" \
#     --slug "aegis" \
#     --daemon-name "aegisd" \
#     --cli-alias "aegisctl" \
#     --env-prefix "AEGIS" \
#     --bundle-id "ai.aegis.client" \
#     --domain "aegis.local"

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
BRAND_FILE="$ROOT_DIR/brand.toml"

read_toml_val() {
    key="$1"
    sed -n "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*\"\(.*\)\"[[:space:]]*$/\1/p" "$BRAND_FILE" | head -n 1
}

OLD_DISPLAY=$(read_toml_val display_name)
OLD_SLUG=$(read_toml_val slug)
OLD_DAEMON=$(read_toml_val daemon_name)
OLD_CLI=$(read_toml_val cli_alias)
OLD_ENV=$(read_toml_val env_prefix)
OLD_BUNDLE=$(read_toml_val bundle_id)
OLD_DOMAIN=$(read_toml_val default_domain)

NEW_DISPLAY="$OLD_DISPLAY"
NEW_SLUG="$OLD_SLUG"
NEW_DAEMON=""
NEW_CLI=""
NEW_ENV=""
NEW_BUNDLE=""
NEW_DOMAIN=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --display-name) NEW_DISPLAY="$2"; shift 2 ;;
        --slug)         NEW_SLUG="$2"; shift 2 ;;
        --daemon-name)  NEW_DAEMON="$2"; shift 2 ;;
        --cli-alias)    NEW_CLI="$2"; shift 2 ;;
        --env-prefix)   NEW_ENV="$2"; shift 2 ;;
        --bundle-id)    NEW_BUNDLE="$2"; shift 2 ;;
        --domain)       NEW_DOMAIN="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,15p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

if [ -z "$NEW_DAEMON" ]; then NEW_DAEMON="${NEW_SLUG}d"; fi
if [ -z "$NEW_CLI" ]; then NEW_CLI="${NEW_SLUG}ctl"; fi
if [ -z "$NEW_ENV" ]; then NEW_ENV=$(printf '%s' "$NEW_SLUG" | tr '[:lower:]-' '[:upper:]_'); fi
if [ -z "$NEW_BUNDLE" ]; then NEW_BUNDLE="ai.${NEW_SLUG}.client"; fi
if [ -z "$NEW_DOMAIN" ]; then NEW_DOMAIN="${NEW_SLUG}.local"; fi

echo "Rebranding repository:"
echo "  display_name : $OLD_DISPLAY -> $NEW_DISPLAY"
echo "  slug         : $OLD_SLUG -> $NEW_SLUG"
echo "  daemon_name  : $OLD_DAEMON -> $NEW_DAEMON"
echo "  cli_alias    : $OLD_CLI -> $NEW_CLI"
echo "  env_prefix   : $OLD_ENV -> $NEW_ENV"
echo "  bundle_id    : $OLD_BUNDLE -> $NEW_BUNDLE"
echo "  domain       : $OLD_DOMAIN -> $NEW_DOMAIN"

replace_in_file() {
    file="$1"
    from="$2"
    to="$3"
    [ -f "$file" ] || return 0
    tmp="${file}.rename.tmp"
    sed "s|${from}|${to}|g" "$file" > "$tmp"
    mv "$tmp" "$file"
}

cat > "$BRAND_FILE" <<EOF
# Single source of truth for product branding.
# Change these values or run \`scripts/rename.sh\` to rebrand the entire monorepo.

[brand]
display_name = "${NEW_DISPLAY}"
slug = "${NEW_SLUG}"
daemon_name = "${NEW_DAEMON}"
cli_alias = "${NEW_CLI}"
env_prefix = "${NEW_ENV}"
bundle_id = "${NEW_BUNDLE}"
default_domain = "${NEW_DOMAIN}"
tagline = "Private, local-first personal AI operating system"
EOF

replace_in_file "$ROOT_DIR/crates/daemon/Cargo.toml" "name = \"${OLD_DAEMON}\"" "name = \"${NEW_DAEMON}\""
replace_in_file "$ROOT_DIR/apps/web/capacitor.config.ts" "appId: '${OLD_BUNDLE}'" "appId: '${NEW_BUNDLE}'"
replace_in_file "$ROOT_DIR/apps/web/capacitor.config.ts" "appName: '${OLD_DISPLAY}'" "appName: '${NEW_DISPLAY}'"
replace_in_file "$ROOT_DIR/apps/desktop-agent/tauri.conf.json" "\"productName\": \"${OLD_DISPLAY}\"" "\"productName\": \"${NEW_DISPLAY}\""
replace_in_file "$ROOT_DIR/apps/desktop-agent/tauri.conf.json" "\"identifier\": \"${OLD_BUNDLE}\"" "\"identifier\": \"${NEW_BUNDLE}\""
replace_in_file "$ROOT_DIR/apps/desktop-agent/tauri.bundle.conf.json" "\"binaries/${OLD_DAEMON}\"" "\"binaries/${NEW_DAEMON}\""

OLD_UNIT="$ROOT_DIR/deploy/systemd/${OLD_DAEMON}.service"
NEW_UNIT="$ROOT_DIR/deploy/systemd/${NEW_DAEMON}.service"
if [ -f "$OLD_UNIT" ]; then
    replace_in_file "$OLD_UNIT" "$OLD_DISPLAY" "$NEW_DISPLAY"
    replace_in_file "$OLD_UNIT" "$OLD_DAEMON" "$NEW_DAEMON"
    replace_in_file "$OLD_UNIT" "$OLD_SLUG" "$NEW_SLUG"
    replace_in_file "$OLD_UNIT" "$OLD_ENV" "$NEW_ENV"
    if [ "$OLD_UNIT" != "$NEW_UNIT" ]; then
        mv "$OLD_UNIT" "$NEW_UNIT"
    fi
fi

replace_in_file "$ROOT_DIR/config.example.toml" "$OLD_SLUG" "$NEW_SLUG"
replace_in_file "$ROOT_DIR/config.example.toml" "$OLD_DOMAIN" "$NEW_DOMAIN"
replace_in_file "$ROOT_DIR/deploy/docker/docker-compose.yml" "$OLD_SLUG" "$NEW_SLUG"
replace_in_file "$ROOT_DIR/deploy/docker/docker-compose.yml" "$OLD_DAEMON" "$NEW_DAEMON"

echo "Rebrand complete. Rebuild Rust workspace and apps/web to apply compile-time constants."
