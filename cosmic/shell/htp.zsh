# Hack the Planet OS (htp-os) v0.0.1-alpha
# Operator Zsh Dotfile: aliases, engagement helpers, and Starship cyber-ops prompt
# Installed to /etc/skel/.config/htp/htp.zsh by `htp-setup apply --execute --target-root`

# ---------------------------------------------------------------------------
# Environment & Prompt Defaults
# ---------------------------------------------------------------------------
export HTP_VERSION="0.0.1-alpha"
export HTP_ENGAGEMENTS_DIR="${HTP_ENGAGEMENTS_DIR:-$HOME/.local/share/htp-os/engagements}"
export HTP_AIR_GAP="${HTP_AIR_GAP:-1}"
export STARSHIP_CONFIG="${STARSHIP_CONFIG:-$HOME/.config/starship.toml}"

if [ -d "$HOME/.local/bin" ]; then
    case ":$PATH:" in
        *":$HOME/.local/bin:"*) ;;
        *) export PATH="$HOME/.local/bin:$PATH" ;;
    esac
fi

# Initialize Starship when available
if command -v starship >/dev/null 2>&1; then
    eval "$(starship init zsh 2>/dev/null || true)"
fi

# ---------------------------------------------------------------------------
# Core Operator Aliases (htp, htp-eng, htp-kb, htp-audit, htp-report, htp-toolbox)
# ---------------------------------------------------------------------------
alias htp-doc='htp doctor'
alias htp-ver='htp version'
alias htp-motd='htp banner'
alias htp-val='htp-setup validate'
alias htp-hw='htp-setup detect-hw'

alias htp-eng-ls='htp-eng list'
alias htp-eng-st='htp-eng status'
alias htp-eng-ver='htp-eng verify-audit'

alias htp-kb-cats='htp-kb categories'
alias htp-kb-s='htp-kb search'
alias htp-kb-show='htp-kb show'

alias htp-audit-model='htp-audit model-scan'
alias htp-audit-mcp='htp-audit mcp-audit --'
alias htp-audit-rag='htp-audit rag-audit'

alias htp-rep='htp-report generate --format all'
alias htp-rep-ls='htp-report list'

alias htp-box-ls='htp-toolbox list'
alias htp-box-st='htp-toolbox status'
alias htp-box-run='htp-toolbox run'
alias htp-pkg-s='htp-pkg search'
alias htp-pkg-st='htp-pkg status'

alias htp-ai-st='htp-ai status'
alias htp-lab-ls='htp-lab list'

# ---------------------------------------------------------------------------
# Operator Helper Functions
# ---------------------------------------------------------------------------

# Create and activate a new scoped engagement workspace
htp-eng-new() {
    if [ $# -lt 1 ]; then
        echo "Usage: htp-eng-new <name> [--mode lab|client] [--include TARGET ...]" >&2
        return 2
    fi
    htp-eng new "$@"
}

# Switch active engagement and show current status
htp-eng-use() {
    if [ $# -ne 1 ]; then
        echo "Usage: htp-eng-use <name>" >&2
        return 2
    fi
    htp-eng use "$1" && htp-eng status
}

# Quick active scope evaluation helper
htp-scope() {
    if [ $# -lt 1 ]; then
        echo "Usage: htp-scope <target> [--active]" >&2
        return 2
    fi
    htp-eng check-scope "$@"
}

# Search offline FTS5 knowledge base and show top entry details
htp-kb-find() {
    if [ $# -lt 1 ]; then
        echo "Usage: htp-kb-find <query>" >&2
        return 2
    fi
    htp-kb search "$*"
}

# Run an interactive shell or command inside one of the 15 htp-box-* OCI toolboxes
htp-box-enter() {
    if [ $# -lt 1 ]; then
        echo "Usage: htp-box-enter <htp-box-name> [cmd...]  (run 'htp-toolbox list' for all 15 toolboxes)" >&2
        return 2
    fi
    local box="$1"
    shift
    if [ $# -eq 0 ]; then
        htp-toolbox run "$box" -- /bin/sh
    else
        htp-toolbox run "$box" -- "$@"
    fi
}

# Display current Hack the Planet OS operator context
htp-env() {
    local active_eng="(none)"
    if [ -r "$HTP_ENGAGEMENTS_DIR/.active" ]; then
        active_eng="$(tr -d '\r\n' < "$HTP_ENGAGEMENTS_DIR/.active")"
    fi
    printf 'HTP_VERSION=%s\n' "$HTP_VERSION"
    printf 'HTP_ENGAGEMENTS_DIR=%s\n' "$HTP_ENGAGEMENTS_DIR"
    printf 'HTP_ACTIVE_ENGAGEMENT=%s\n' "${active_eng:-"(none)"}"
    printf 'HTP_AIR_GAP=%s\n' "$HTP_AIR_GAP"
}

# HACK THE PLANET OS login banner (opt-out with HTP_BANNER=0; auto-fits terminal width)
htp-banner-motd() {
    if [ "${HTP_BANNER:-1}" = "1" ] && [ -t 1 ] && command -v htp >/dev/null 2>&1; then
        htp banner 2>/dev/null || true
    fi
}
if [[ -o interactive ]] && [ -z "${HTP_BANNER_SHOWN:-}" ]; then
    export HTP_BANNER_SHOWN=1
    htp-banner-motd
fi
