#!/bin/sh
set -eu

script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
repo_root=$(git -C "$script_dir/.." rev-parse --show-toplevel)
hooks_dir=$(git -C "$repo_root" rev-parse --git-path hooks)

case "$hooks_dir" in
    /*) ;;
    *) hooks_dir="$repo_root/$hooks_dir" ;;
esac

mkdir -p "$hooks_dir"
hook_path="$hooks_dir/commit-msg"

if [ -e "$hook_path" ]; then
    if grep -Fqx "sed -i '/^[Cc]o-[Aa]uthored-[Bb]y:.*[Cc]opilot/d' \"\$1\"" "$hook_path"; then
        printf 'Commit-message hook already installed at %s\n' "$hook_path"
        exit 0
    fi
    printf 'Refusing to overwrite existing hook: %s\n' "$hook_path" >&2
    exit 1
fi

cat > "$hook_path" <<'HOOK'
#!/bin/sh
sed -i '/^[Cc]o-[Aa]uthored-[Bb]y:.*[Cc]opilot/d' "$1"
HOOK
chmod +x "$hook_path"
printf 'Installed commit-message hook at %s\n' "$hook_path"
