# Linux administrator management v3.4.0 - Windows PowerShell 5.1 / PowerShell 7
$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$KeyDir = $PSScriptRoot
$RegistryPath = Join-Path $PSScriptRoot 'admin-manage.psd1'
$script:LastLogin = ''
$script:LastKey = ''
Clear-Host
foreach ($tool in @('ssh.exe','ssh-keygen.exe')) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "Missing $tool. Install the Windows OpenSSH Client." }
}
function Confirm-Yes([string]$Prompt) { return ((Read-Host "$Prompt [y/N]") -match '^[yY]$') }
function Get-SshProfile([string]$ServerName) {
    $debugFile = [IO.Path]::GetTempFileName()
    try {
        $lines = @(& ssh.exe -G -T -v -E $debugFile $ServerName)
        Check-Interrupted $LASTEXITCODE
        if ($LASTEXITCODE -ne 0) { throw 'Cannot read SSH configuration.' }
        $effective = @{}
        foreach ($line in $lines) {
            if ($line -match '^(hostname|user|port)\s+(.+)$') { $effective[$Matches[1]] = $Matches[2].Trim() }
        }
        if (-not $effective.hostname -or -not $effective.user -or -not $effective.port) { throw 'Incomplete OpenSSH configuration.' }
        $specific = $false
        foreach ($line in Get-Content -LiteralPath $debugFile) {
            if ($line -match 'Applying options for\s+(.+?)\s*$' -and $Matches[1] -ne '*') { $specific = $true }
        }
        return [pscustomobject]@{ Known=$specific; HostName=$effective.hostname; User=$effective.user; Port=$effective.port }
    } finally { Remove-Item -LiteralPath $debugFile -Force -ErrorAction SilentlyContinue }
}

$RemoteCode = @'
#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export LC_ALL=C
ACTIVE=${5:-}
[[ $ACTIVE =~ ^[a-z_][a-z0-9_-]{0,22}$ ]] || { echo '[ERROR] Invalid group name.' >&2; exit 1; }
case $ACTIVE in root|sudo|wheel|adm|admin|docker|lxd|disk|shadow|staff|users|systemd-*|*-revoked) echo '[ERROR] Reserved or privileged group name.' >&2; exit 1;; esac
if [[ $ACTIVE == *-admins ]]; then REVOKED=${ACTIVE%-admins}-admin-revoked; else REVOKED=$ACTIVE-revoked; fi
SUDOFILE=/etc/sudoers.d/$ACTIVE
SSHFILE=/etc/ssh/sshd_config.d/00-$ACTIVE.conf
LOG=/var/log/admin-management.log
SSHD=/usr/sbin/sshd
TMP=''
SSH_PROBE=''
trap 'echo; echo "Interrupted. Check the operation state before retrying."; exit 130' INT
trap 'exit 143' TERM HUP
trap '[[ -z $SSH_PROBE ]] || rm -f -- "$SSH_PROBE"; [[ -z $TMP ]] || rm -rf -- "$TMP"' EXIT
trap 'echo "[ERROR] Line $LINENO. Operation incomplete; check the current state." >&2' ERR
fail() { echo "[ERROR] $*" >&2; exit 1; }
log() { printf '%s host=%s actor=%s %s\n' "$(date -Is)" "$(hostname)" "${SUDO_USER:-root}" "$*" >> "$LOG"; }
local_user() { awk -F: -v u="$1" '$1==u {found=1} END {exit !found}' /etc/passwd; }
member() { id -nG "$1" 2>/dev/null | tr ' ' '\n' | grep -Fxq -- "$2"; }
valid_login() { [[ $1 =~ ^[a-z_][a-z0-9_.-]{0,30}[a-z0-9_]$ || $1 =~ ^[a-z_]$ ]]; }
secure_dir() { local p=$1; [[ -d $p && ! -L $p && $(stat -c %u "$p") == 0 ]] || fail "Unsafe directory: $p"; (( (8#$(stat -c %a "$p") & 0022) == 0 )) || fail "Directory writable by non-root: $p"; }
secure_file() { local p=$1; [[ -f $p && ! -L $p && $(stat -c %u "$p") == 0 ]] || fail "Unsafe file: $p"; (( (8#$(stat -c %a "$p") & 0022) == 0 )) || fail "File writable by non-root: $p"; }
require_root() {
    [[ $EUID == 0 ]] || fail 'Root privileges required.'
    for cmd in flock getent id usermod gpasswd chage runuser ssh-keygen sudo visudo sha256sum; do command -v "$cmd" >/dev/null || fail "Missing command: $cmd"; done
    [[ -x $SSHD ]] || fail 'sshd not found.'
    exec 9>/run/admin-management.lock
    flock -n 9 || fail 'Another management operation is running.'
    TMP=$(mktemp -d /run/admin-management.XXXXXXXX)
}
init_log() {
    if [[ ! -e $LOG && ! -L $LOG ]]; then install -m 600 /dev/null "$LOG"; fi
    secure_file "$LOG"; chmod 600 "$LOG"
}
sshd_effective() {
    local u=$1 addr=127.0.0.1 laddr=127.0.0.1 port=22 unused
    if [[ -n ${SSH_CONNECTION:-} ]]; then read -r addr unused laddr port <<< "$SSH_CONNECTION"; fi
    shift
    "$SSHD" -T "$@" -C "user=$u,host=$addr,addr=$addr,laddr=$laddr,lport=$port"
}
reload_ssh() {
    if systemctl is-active --quiet ssh.service; then systemctl reload ssh.service
    elif systemctl is-active --quiet sshd.service; then systemctl reload sshd.service
    else return 1; fi
}
verify_ssh() {
    local u=$1 conf
    conf=$(sshd_effective "$u") || return 1
    grep -Fxq 'authenticationmethods publickey' <<< "$conf" &&
    grep -Fxq 'pubkeyauthentication yes' <<< "$conf" &&
    grep -Fxq 'passwordauthentication no' <<< "$conf" &&
    grep -Eq '^(kbdinteractiveauthentication|challengeresponseauthentication) no$' <<< "$conf" &&
    grep -Fxq 'usepam yes' <<< "$conf" &&
    grep -Eq '^authorizedkeysfile (\.ssh/authorized_keys|%h/\.ssh/authorized_keys)$' <<< "$conf" &&
    grep -Fxq 'authorizedkeyscommand none' <<< "$conf" &&
    grep -E '^denygroups ' <<< "$conf" | grep -Eq "(^| )$REVOKED( |$)"
}
verify_deny() { sshd_effective "$1" | grep -E '^denygroups ' | grep -Eq "(^| )$REVOKED( |$)"; }
without_managed_deny() {
    awk -v g="$REVOKED" '/^denygroups / {s=""; for(i=2;i<=NF;i++) if($i!=g) s=s " " $i; if(s!="") print "denygroups" s; next} {print}' "$1"
}
make_policy() {
    printf '%%%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$ACTIVE" > "$TMP/sudo"
    cat > "$TMP/ssh" <<POLICY
# Managed by admin-manage.ps1. Do not edit manually.
DenyGroups $REVOKED
Match Group $ACTIVE
    PubkeyAuthentication yes
    AuthenticationMethods publickey
    PasswordAuthentication no
    ChallengeResponseAuthentication no
    AuthorizedKeysFile .ssh/authorized_keys
    AuthorizedKeysCommand none
Match all
POLICY
}
policy_exists() {
    [[ -f $SUDOFILE && ! -L $SUDOFILE && -f $SSHFILE && ! -L $SSHFILE ]] || return 1
    secure_file "$SUDOFILE"; secure_file "$SSHFILE"
    make_policy
    cmp -s "$TMP/sudo" "$SUDOFILE" && cmp -s <(grep -v '^#' "$TMP/ssh") <(grep -v '^#' "$SSHFILE")
}
# Preflight the actual Include path before creating or modifying an account.
# A comment-only probe cannot alter SSH policy. Never reload SSH here.
preflight_policy() {
    local conf trace="$TMP/include-trace"
    secure_dir /etc/sudoers.d; secure_dir /etc/ssh/sshd_config.d
    if [[ ! -e $SSHFILE && ! -L $SSHFILE ]]; then
        (set -o noclobber; printf '# Temporary admin-manage Include probe; no settings.\n' > "$SSHFILE") || fail "Cannot create Include probe: $SSHFILE"
        SSH_PROBE=$SSHFILE
    else
        secure_file "$SSHFILE"
    fi
    if ! conf=$(sshd_effective root -ddd 2> "$trace"); then
        cat "$trace" >&2
        fail 'Cannot evaluate SSH configuration. Accounts unchanged.'
    fi
    if [[ -n $SSH_PROBE ]]; then rm -f -- "$SSH_PROBE"; SSH_PROBE=''; fi
    if ! grep -Fq -- "config $SSHFILE len " "$trace"; then
        echo "[ERROR] Cannot confirm that sshd reads $SSHFILE. Accounts unchanged." >&2
        echo "Review the global Include directives in /etc/ssh/sshd_config." >&2
        echo "After backing up the configuration, consider adding: Include $SSHFILE" >&2
        echo 'Validate with sshd -t before reloading SSH; keep independent recovery access.' >&2
        exit 1
    fi
    grep -Fxq 'usepam yes' <<< "$conf" || fail 'UsePAM is not enabled. Accounts unchanged.'
}
setup_policy() {
    local u=$1 created_ssh=0 created_sudo=0
    secure_dir /etc/sudoers.d; secure_dir /etc/ssh/sshd_config.d
    "$SSHD" -t || fail 'Existing SSH configuration is invalid.'
    visudo -c >/dev/null || fail 'Existing sudo configuration is invalid.'
    make_policy
    if [[ -e $SUDOFILE || -L $SUDOFILE ]]; then secure_file "$SUDOFILE"; cmp -s "$TMP/sudo" "$SUDOFILE" || fail "Configuration conflict: $SUDOFILE"; fi
    if [[ -e $SSHFILE || -L $SSHFILE ]]; then secure_file "$SSHFILE"; cmp -s <(grep -v '^#' "$TMP/ssh") <(grep -v '^#' "$SSHFILE") || fail "Configuration conflict: $SSHFILE"; fi
    sshd_effective root > "$TMP/root-before"
    if [[ ! -e $SUDOFILE ]]; then install -m 440 "$TMP/sudo" "$SUDOFILE"; created_sudo=1; fi
    if [[ ! -e $SSHFILE ]]; then install -m 600 "$TMP/ssh" "$SSHFILE"; created_ssh=1; fi
    local reason=''
    if ! visudo -c >/dev/null; then reason='sudo configuration validation failed (visudo -c).'
    elif ! "$SSHD" -t; then reason='SSH configuration validation failed (sshd -t).'
    elif ! verify_ssh "$u"; then
        reason="Effective SSH policy for $u does not match the required key-only policy. Check Include, Match and UsePAM."
        echo "=== Effective SSH settings for $u ===" >&2
        sshd_effective "$u" | grep -E '^(usepam|authenticationmethods|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|authorizedkeysfile|authorizedkeyscommand|denygroups|allowgroups|allowusers|denyusers) ' >&2 || true
    elif ! sshd_effective root > "$TMP/root-after"; then reason='Cannot evaluate root SSH policy.'
    elif ! diff -u <(without_managed_deny "$TMP/root-before") <(without_managed_deny "$TMP/root-after"); then reason='The proposed SSH policy would change existing root settings.'
    fi
    if [[ -n $reason ]]; then
        (( created_ssh == 0 )) || rm -f -- "$SSHFILE"
        (( created_sudo == 0 )) || rm -f -- "$SUDOFILE"
        fail "$reason New policy files removed. Account remains quarantined."
    fi
    if ! reload_ssh; then
        (( created_ssh == 0 )) || rm -f -- "$SSHFILE"
        (( created_sudo == 0 )) || rm -f -- "$SUDOFILE"
        if (( created_ssh )); then reload_ssh || true; fi
        fail 'SSH reload failed. New policy files removed.'
    fi
}
# Run as the target user: never follow user-controlled paths with root privileges.
write_keys() {
    local u=$1 file=$2 home
    home=$(getent passwd "$u" | cut -d: -f6)
    [[ -n $home && $home == /* && $home != / ]] || return 1
    runuser -u "$u" -- /bin/bash -c '
        set -eu; umask 077
        cd -- "$1"
        [[ ! -L .ssh ]]
        mkdir -p .ssh; chmod 700 .ssh
        t=$(mktemp .ssh/.authorized_keys.XXXXXXXX)
        trap '\''rm -f -- "$t"'\'' EXIT
        cat > "$t"; chmod 600 "$t"
        mv -Tf -- "$t" .ssh/authorized_keys
    ' bash "$home" < "$file"
    if command -v restorecon >/dev/null; then
        [[ ! -L $home && ! -L $home/.ssh ]] || return 1
        restorecon -F -- "$home/.ssh" "$home/.ssh/authorized_keys"
    fi
}

# All requests arrive with explicit validated arguments; no interactive remote prompts.
state_of() {
    local u=$1 uid
    if ! getent passwd "$u" >/dev/null; then echo new; return; fi
    if ! local_user "$u"; then echo unmanaged; return; fi
    uid=$(id -u "$u")
    if [[ $uid == 0 ]] || [[ $(awk -F: -v id="$uid" '$3==id {n++} END {print n+0}' /etc/passwd) != 1 ]]; then echo unmanaged; return; fi
    if member "$u" "$REVOKED"; then
        if member "$u" "$ACTIVE"; then echo quarantine; else echo revoked; fi
    elif member "$u" "$ACTIVE"; then echo active
    else echo unmanaged; fi
}
read_keys() {
    local u=$1 out=$2 home
    home=$(getent passwd "$u" | cut -d: -f6)
    [[ $home == /* && $home != / ]] || return 1
    runuser -u "$u" -- /bin/bash -c '
        set -eu
        cd -- "$1"
        [[ ! -L .ssh ]]
        if [[ ! -e .ssh ]]; then exit 0; fi
        [[ -d .ssh && ! -L .ssh/authorized_keys ]]
        if [[ ! -e .ssh/authorized_keys ]]; then exit 0; fi
        [[ -f .ssh/authorized_keys ]]
        cat -- .ssh/authorized_keys
    ' bash "$home" > "$out"
}
key_ids() { { ssh-keygen -lf "$1" 2>/dev/null || true; } | awk '{print $2}' | sort -u; }
key_material() {
    # Options or additional unrecognized lines must not be silently treated as identical.
    awk 'NF && $1 !~ /^#/ {if ($1 ~ /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com)$/ && $2 ~ /^[A-Za-z0-9+\/=]+$/) print $1 " " $2; else print "UNRECOGNIZED:" $0}' "$1" | sort -u
}
state_token() { { printf '%s\n' "$1"; sha256sum < "$TMP/current"; } | sha256sum | awk '{print $1}'; }
load_state() {
    state=$(state_of "$u")
    : > "$TMP/current"
    case $state in active|revoked|quarantine) read_keys "$u" "$TMP/current" || fail "Cannot safely read authorized_keys for $u.";; esac
    token=$(state_token "$state")
}
validate_new_key() {
    printf '%s' "$1" | base64 -d > "$TMP/new" || fail 'Invalid key payload.'
    [[ $(wc -l < "$TMP/new") == 1 ]] || fail 'Exactly one public key required.'
    LC_ALL=C grep -Exq '(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,2}' "$TMP/new" || fail 'Invalid public key.'
    ssh-keygen -lf "$TMP/new" >/dev/null || fail 'Invalid public key.'
}
verify_sudo() {
    sudo -n -l -U "$1" > "$TMP/sudo-check" || return 1
    grep -Eq 'NOPASSWD:[[:space:]]*ALL([[:space:]]|$)' "$TMP/sudo-check"
}
# Recover only the narrowly defined incomplete initial grant from v2.0.
# Both policy files are absent, the sole member of both groups is the
# selected, expired, locked local account, with no authorized keys.
can_resume_initial_grant() {
    [[ $state == quarantine && ! -e $SSHFILE && ! -L $SSHFILE && ! -e $SUDOFILE && ! -L $SUDOFILE ]] || return 1
    [[ $(getent group "$ACTIVE" | cut -d: -f4) == "$u" && $(getent group "$REVOKED" | cut -d: -f4) == "$u" ]] || return 1
    [[ ! -s $TMP/current ]] || return 1
    awk -F: -v u="$u" '$1==u && $2 ~ /^(!|\*)/ && $8=="0" {ok=1} END {exit !ok}' /etc/shadow || return 1
    secure_file "$LOG"
    awk -v u="$u" '$NF==("user=" u) && $(NF-1)=="ADD_START" {ok=1} END {exit !ok}' "$LOG" || return 1
}
init_groups() {
    local g gid resume=0
    secure_dir /etc/sudoers.d; secure_dir /etc/ssh/sshd_config.d
    if can_resume_initial_grant; then resume=1; fi
    for g in "$ACTIVE" "$REVOKED"; do
        if getent group "$g" >/dev/null; then
            grep -q "^$g:" /etc/group || fail "Group $g is not local."
            gid=$(getent group "$g" | cut -d: -f3)
            if awk -F: -v g="$gid" '$4==g {found=1} END {exit !found}' /etc/passwd; then fail "Group $g is a primary group; manual review required."; fi
            if [[ ! -e $SSHFILE || ! -e $SUDOFILE ]] && [[ -n $(getent group "$g" | cut -d: -f4) ]] && (( resume == 0 )); then fail "Group $g already has members without complete managed policy."; fi
        else groupadd "$g"; fi
    done
}
check_duplicate() {
    local other unused uid gid rest st candidate
    candidate=$(key_ids "$TMP/new")
    while IFS=: read -r other unused uid gid rest; do
        [[ $other != "$u" && $uid != 0 ]] || continue
        st=$(state_of "$other")
        case $st in active|quarantine|revoked) ;; *) continue;; esac
        read_keys "$other" "$TMP/other" || fail "Cannot verify keys for $other."
        if [[ -s $TMP/other ]] && key_ids "$TMP/other" | grep -Fxq -- "$candidate"; then fail "This key is already used by $other."; fi
    done < /etc/passwd
}
require_root
op=${1:-}; u=${2:-}; expected=${3:-}; payload=${4:-}
if [[ $op == list ]]; then
    printf 'LAM_HOST=%s\n' "$(hostname)"
    while IFS=: read -r name unused uid gid rest; do
        [[ $uid != 0 ]] && valid_login "$name" || continue
        if ! member "$name" "$ACTIVE" && ! member "$name" "$REVOKED"; then continue; fi
        st=$(state_of "$name")
        case $st in active|revoked|quarantine) printf 'LAM_USER=%s|%s\n' "$name" "$st";; esac
    done < /etc/passwd
    exit 0
fi
valid_login "$u" && [[ $u != root ]] || fail 'Invalid login.'
load_state
if [[ $op == inspect ]]; then
    printf 'LAM_STATE=%s\nLAM_TOKEN=%s\n' "$state" "$token"
    if [[ $state == unmanaged ]]; then
        if local_user "$u"; then echo 'LAM_ORIGIN=local'; else echo 'LAM_ORIGIN=external'; fi
    fi
    if [[ -s $TMP/current ]]; then
        echo 'Current keys (fingerprints):'
        key_ids "$TMP/current" | while read -r fp; do printf 'LAM_FP=%s\n' "$fp"; done
        ssh-keygen -lf "$TMP/current" || echo 'Some key entries were not recognized.'
    fi
    if [[ $state == active ]]; then
        if policy_exists && verify_ssh "$u" && verify_sudo "$u" && [[ $(getent shadow "$u" | cut -d: -f2) == '!' ]] && [[ -z $(getent shadow "$u" | cut -d: -f8) ]]; then echo 'LAM_HEALTH=1'; else echo 'LAM_HEALTH=0'; fi
    elif [[ $state == revoked ]]; then
        if policy_exists && verify_deny "$u" && [[ $(getent shadow "$u" | cut -d: -f8) == 0 ]] && [[ ! -s $TMP/current ]] && ! sudo -n -l -U "$u" >/dev/null 2>&1 && ! pgrep -u "$(id -u "$u")" >/dev/null 2>&1; then echo 'LAM_HEALTH=1'; else echo 'LAM_HEALTH=0'; fi
    fi
    if [[ -n $payload ]]; then
        validate_new_key "$payload"
        if cmp -s <(key_material "$TMP/current") <(key_material "$TMP/new"); then echo 'LAM_SAME=1'; else echo 'LAM_SAME=0'; fi
    fi
    exit 0
fi
[[ $expected == "$token" ]] || fail 'Account changed since inspection. Retry the operation.'
[[ $state != unmanaged ]] || fail 'Unmanaged account will not be modified.'
# Prevent changes to the account running this session.
if [[ ${SUDO_USER:-} == "$u" || $(logname 2>/dev/null || true) == "$u" ]]; then fail 'Cannot modify the current session account. Connect independently as root.'; fi
if [[ $state != new && $(cat /proc/self/loginuid 2>/dev/null || true) == "$(id -u "$u")" ]]; then fail 'Cannot modify the current session account.'; fi
case $op in
    grant|update)
        validate_new_key "$payload"
        check_duplicate
        if [[ $op == update ]]; then
            [[ $state == active ]] || fail 'Only active administrators can be updated.'
            policy_exists && verify_ssh "$u" && verify_sudo "$u" || fail 'Managed SSH/sudo policy is not effective; manual review required.'
            if cmp -s <(key_material "$TMP/current") <(key_material "$TMP/new"); then echo '[OK] Key matches; no changes.'; exit 0; fi
            init_log; log "UPDATE_START user=$u"
            write_keys "$u" "$TMP/new" || fail 'Cannot replace authorized_keys.'
            log "UPDATE_OK user=$u fingerprint=$(key_ids "$TMP/new")"
            echo "[OK] Key for $u updated. Existing sessions are not terminated."
            exit 0
        fi
        [[ $state == new || $state == revoked || $state == quarantine ]] || fail 'Use key update for an active account.'
        # Check existing configuration before creating an account or changing groups.
        "$SSHD" -t || fail 'Existing SSH configuration is invalid. Accounts unchanged.'
        visudo -c >/dev/null || fail 'Invalid existing sudo configuration. Accounts unchanged.'
        if [[ -e $SSHFILE || -e $SUDOFILE || -L $SSHFILE || -L $SUDOFILE ]]; then
            policy_exists || fail 'Existing policy files conflict; manual review required.'
        fi
        preflight_policy
        init_log
        init_groups
        log "ADD_START user=$u"
        if [[ $state == new ]]; then
            useradd -m -U -s /bin/bash -G "$REVOKED" "$u"
            chage -E 0 "$u"
        fi
        usermod -aG "$REVOKED,$ACTIVE" "$u"
        setup_policy "$u"
        usermod -p '!' -s /bin/bash "$u"
        write_keys "$u" "$TMP/new" || fail 'Cannot install key; account remains quarantined.'
        chage -E -1 -I -1 -M -1 "$u"
        verify_sudo "$u" || fail 'NOPASSWD ALL not effective; account remains quarantined.'
        gpasswd -d "$u" "$REVOKED" >/dev/null
        log "ADD_OK user=$u fingerprint=$(key_ids "$TMP/new")"
        echo "[OK] Access granted for $u. Verify a separate SSH login and sudo -n id -u."
        ;;
    revoke)
        [[ $state == active || $state == quarantine || $state == revoked ]] || fail 'No active managed access.'
        policy_exists || fail 'Managed policy files do not match; manual review required.'
        secure_file "$SSHFILE"; getent group "$REVOKED" >/dev/null || fail "Missing group $REVOKED."
        verify_deny "$u" || fail 'DenyGroups is not effective; no changes.'
        init_log; log "REVOKE_START user=$u"
        uid=$(id -u "$u")
        usermod -aG "$REVOKED" "$u"
        chage -E 0 "$u"; usermod -L "$u"
        if member "$u" "$ACTIVE"; then gpasswd -d "$u" "$ACTIVE" >/dev/null; fi
        incomplete=0
        if ! write_keys "$u" /dev/null; then incomplete=1; echo '[WARNING] Cannot clear authorized_keys. SSH is denied by policy.'; log "REVOKE_WARN keys user=$u"; fi
        nologin=$(command -v nologin || true); [[ -n $nologin ]] || nologin=/sbin/nologin
        usermod -s "$nologin" "$u"
        if command -v loginctl >/dev/null; then loginctl terminate-user "$u" >/dev/null 2>&1 || true; fi
        pkill -KILL -u "$uid" 2>/dev/null || true
        if sudo -n -l -U "$u" > "$TMP/remaining-sudo" 2>&1; then incomplete=1; echo '[WARNING] Other sudo rules:'; cat "$TMP/remaining-sudo"; log "REVOKE_WARN other_sudo user=$u"; fi
        if pgrep -u "$uid" >/dev/null 2>&1; then incomplete=1; echo '[WARNING] User processes remain.'; fi
        if (( incomplete )); then log "REVOKE_INCOMPLETE user=$u"; fail 'Managed SSH blocked but additional cleanup is required; review warnings.'; fi
        log "REVOKE_OK user=$u"
        echo "[OK] Managed access for $u revoked. Account and home retained."
        echo 'Review root processes and alternative access previously created by the administrator.'
        ;;
    *) fail 'Unknown operation.';;
esac
'@
$RemoteCode = $RemoteCode.Replace("`r",'')

function Valid-Login([string]$Name) {
    return ($Name -cmatch '^[a-z_](?:[a-z0-9_.-]{0,30}[a-z0-9_])?$' -and $Name -cne 'root')
}
function Valid-Group([string]$Name) {
    return ($Name -cmatch '^[a-z_][a-z0-9_-]{0,22}$' -and $Name -cnotmatch '^(root|sudo|wheel|adm|admin|docker|lxd|disk|shadow|staff|users|systemd-.*|.*-revoked)$')
}
function Quote-Data([string]$Value) { return "'" + $Value.Replace("'", "''") + "'" }
function Data-Text($Value,[int]$Depth=0) {
    if ($Value -is [System.Collections.IDictionary]) {
        $indent = '    ' * $Depth
        $rows = @('@{')
        foreach ($k in @($Value.Keys | Sort-Object)) {
            $rows += ('    ' + $indent + (Quote-Data ([string]$k)) + ' = ' + (Data-Text $Value[$k] ($Depth+1)))
        }
        $rows += ($indent + '}')
        return ($rows -join "`r`n")
    }
    if ($Value -is [string]) { return (Quote-Data $Value) }
    throw 'Unexpected registry value type.'
}
function Save-Registry {
    $tmp = Join-Path $PSScriptRoot ('.admin-manage.' + [guid]::NewGuid().ToString('N') + '.tmp')
    $backup = "$tmp.bak"
    try {
        $content = "# Linux administrator registry. No passwords or private keys.`r`n" + (Data-Text $script:Registry) + "`r`n"
        [IO.File]::WriteAllText($tmp,$content,[Text.UTF8Encoding]::new($true))
        if ([IO.File]::Exists($RegistryPath)) { [IO.File]::Replace($tmp,$RegistryPath,$backup) }
        else { [IO.File]::Move($tmp,$RegistryPath) }
    } catch {
        throw [System.IO.IOException]::new('Registry could not be saved. Stop and check the file before retrying.', $_.Exception)
    } finally {
        if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
        if ([IO.File]::Exists($backup)) { [IO.File]::Delete($backup) }
    }
}
function Init-Registry {
    if (Test-Path -LiteralPath $RegistryPath) {
        $script:Registry = Import-PowerShellDataFile -LiteralPath $RegistryPath
        if ($script:Registry.Schema -ne '1' -or $script:Registry.Users -isnot [System.Collections.IDictionary]) { throw 'Unsupported or invalid admin-manage.psd1. Restore the original file.' }
        if ($script:Registry.Group -and -not (Valid-Group $script:Registry.Group)) { throw 'Invalid Group in admin-manage.psd1. Correct or remove the Group field.' }
    } else {
        $script:Registry = @{ Schema='1'; Group=''; Users=@{} }
    }
    if (-not $script:Registry.Group) {
        if ($script:Registry.Users.Count) { Write-Warning 'Group is missing but the registry contains accounts. Enter the original group to preserve management of existing access.' }
        do {
            $group = (Read-Host 'Managed administrator group name (required, no default)').Trim()
            if (-not (Valid-Group $group)) { Write-Warning 'Use 1-23 lowercase letters, digits, underscores or hyphens; start with a letter/underscore. Do not use an existing privileged/system group.' }
        } until (Valid-Group $group)
        $script:Registry.Group=$group
        Save-Registry
    }
    Write-Host "Managed group: $($script:Registry.Group)"
    Write-Host 'The group is saved in admin-manage.psd1. To change it, edit Group or move/delete the file to be prompted again.'
    Write-Host 'Changing the group does NOT migrate existing Linux accounts or revoke access. Back up the registry before editing/deleting it.'
}
function Select-Number([string]$Prompt,[int]$Max,[int]$Default=-1) {
    while ($true) {
        $value = (Read-Host $(if ($Default -ge 0) { "$Prompt [$Default]" } else { $Prompt })).Trim()
        if (-not $value -and $Default -ge 0) { return $Default }
        [int]$n=0
        if ([int]::TryParse($value,[ref]$n) -and $n -ge 0 -and $n -le $Max) { return $n }
        Write-Warning 'Invalid selection.'
    }
}
function Read-Login {
    while ($true) {
        $prompt = 'Employee login (e.g. i.ivanov; 0 - back)'
        if ($script:LastLogin) { $prompt = "Employee login (0 - back) [$script:LastLogin]" }
        $login = (Read-Host $prompt).Trim()
        if (-not $login) { $login = $script:LastLogin }
        if ($login -eq '0') { return }
        if (Valid-Login $login) { $script:LastLogin=$login; return $login }
        Write-Warning 'Enter a valid personal login.'
    }
}
function Choose-Login([string]$Action) {
    if ($Action -eq 'grant') { return (Read-Login) }
    $names = @($script:Registry.Users.Keys | Sort-Object)
    if (-not $names.Count) { return (Read-Login) }
    Write-Host 'Registered administrators:'
    for ($i=0; $i -lt $names.Count; $i++) {
        $r = $script:Registry.Users[$names[$i]]
        $n = @($r.Servers.Values | Where-Object { $_.State -ne 'Revoked' }).Count
        Write-Host ('{0}. {1} ({2} servers requiring tracking)' -f ($i+1),$names[$i],$n)
    }
    Write-Host ('{0}. Enter a login manually' -f ($names.Count+1))
    Write-Host '0. Back'
    $default = -1
    for ($i=0; $i -lt $names.Count; $i++) { if ($names[$i] -eq $script:LastLogin) { $default=$i+1 } }
    $choice=Select-Number 'Select administrator' ($names.Count+1) $default
    if ($choice -eq 0) { return }
    if ($choice -eq ($names.Count+1)) { return (Read-Login) }
    $script:LastLogin=$names[$choice-1]
    return $script:LastLogin
}
function Select-Key([string]$Login) {
    $keys = @(Get-ChildItem -LiteralPath $KeyDir -Filter '*.pub' -File | Sort-Object Name)
    if (-not $keys.Count) { Write-Warning "No .pub files in $KeyDir."; return }
    $preferred=$script:LastKey
    if ($script:Registry.Users.ContainsKey($Login) -and $script:Registry.Users[$Login].KeyFile) { $preferred=$script:Registry.Users[$Login].KeyFile }
    $default=-1
    Write-Host 'Public SSH keys:'
    for ($i=0; $i -lt $keys.Count; $i++) {
        Write-Host ('{0}. {1}' -f ($i+1),$keys[$i].Name)
        if ($keys[$i].Name -eq $preferred) { $default=$i+1 }
    }
    Write-Host '0. Back'
    $n=Select-Number 'Select the employee PUBLIC key' $keys.Count $default
    if ($n -eq 0) { return }
    $file=$keys[$n-1].FullName
    $lines=@(Get-Content -LiteralPath $file | Where-Object { $_.Trim() -ne '' })
    if ($lines.Count -ne 1 -or -not ($lines[0] -cmatch '^\s*(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/]+={0,2})(\s+.*)?$')) {
        Write-Warning 'Expected exactly one OpenSSH public key without options.'; return
    }
    $material=$Matches[1]+' '+$Matches[3]+"`n"
    $finger=@(& ssh-keygen.exe -lf $file)
    if ($LASTEXITCODE -ne 0 -or $finger.Count -ne 1 -or -not ($finger[0] -match '^\d+\s+(SHA256:[A-Za-z0-9+/=]+)\s')) { Write-Warning 'Invalid public key.'; return }
    $fp=$Matches[1]
    Write-Host "Selected public key: $($finger[0])"
    if ($script:Registry.Users.ContainsKey($Login)) {
        $previous=$script:Registry.Users[$Login]
        if ($previous.KeyFile -eq $keys[$n-1].Name -and $previous.KeyFingerprint -and $previous.KeyFingerprint -ne $fp) {
            Write-Warning "The saved key file now has a different fingerprint. Previous: $($previous.KeyFingerprint)"
            if (-not (Confirm-Yes 'Use this changed public key file?')) { return }
        }
    }
    $script:LastKey=$keys[$n-1].Name
    return [pscustomobject]@{ File=$script:LastKey; Fingerprint=$fp; Payload=[Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($material)) }
}
function Choose-Servers([string]$Login,[string]$Action) {
    $known=@()
    if ($script:Registry.Users.ContainsKey($Login)) {
        $entries=$script:Registry.Users[$Login].Servers
        if ($Action -eq 'check') { $known=@($entries.Keys | Sort-Object) }
        else { $known=@($entries.Keys | Where-Object { $entries[$_].State -ne 'Revoked' } | Sort-Object) }
    }
    if ($known.Count) {
        Write-Host 'Servers in the registry:'
        foreach ($s in $known) { Write-Host ('  {0} - {1}' -f $s,$entries[$s].State) }
    }
    while ($true) {
        if ($known.Count) { $raw=(Read-Host 'Servers (Enter - all listed; or type names/IPs/aliases; 0 - back)').Trim() }
        else { $raw=(Read-Host 'Servers (space, comma or semicolon separated; 0 - back)').Trim() }
        if ($raw -eq '0') { return }
        if (-not $raw -and $known.Count) { return $known }
        $items=@($raw -split '[\s,;]+' | Where-Object { $_ } | Select-Object -Unique)
        if (-not $items.Count) { continue }
        $bad=@($items | Where-Object { $_ -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$' -or $_ -eq '0' })
        if ($bad.Count) { Write-Warning "Invalid host names or aliases: $($bad -join ', ')"; continue }
        return $items
    }
}
function Connect-Profile([string]$Server,$Saved,[switch]$Manual) {
    $profile=Get-SshProfile $Server
    $opts=@('-o','ConnectTimeout=10','-o','StrictHostKeyChecking=ask')
    $target=$Server
    $identity=''
    $user=$profile.User; $port=$profile.Port; $hostName=$profile.HostName
    if (-not $profile.Known -or $Manual) {
        $defaultUser='root'; $defaultPort='22'
        if ($Saved -and $Saved.SshUser) { $defaultUser=$Saved.SshUser }
        if ($Saved -and $Saved.Port) { $defaultPort=$Saved.Port }
        if ($Manual) {
            $defaultUser=$profile.User; $defaultPort=$profile.Port
            if ($Saved -and $Saved.SshUser) { $defaultUser=$Saved.SshUser }
            if ($Saved -and $Saved.Port) { $defaultPort=$Saved.Port }
            Write-Host 'Manual connection settings:'
        } else { Write-Host 'No specific SSH configuration entry found.' }
        $user=(Read-Host "SSH login [$defaultUser]").Trim(); if (-not $user) { $user=$defaultUser }
        if ($user -notmatch '^[A-Za-z_][A-Za-z0-9_.-]*$') { throw 'Invalid SSH login.' }
        $port=(Read-Host "SSH port [$defaultPort]").Trim(); if (-not $port) { $port=$defaultPort }
        if ($port -notmatch '^\d{1,5}$' -or [int]$port -lt 1 -or [int]$port -gt 65535) { throw 'Invalid SSH port.' }
        if ($Manual) {
            $identity=(Read-Host 'Path to YOUR private key (Enter - standard SSH settings)').Trim().Trim('"')
            if ($identity -and (-not (Test-Path -LiteralPath $identity -PathType Leaf) -or $identity -match '\.(pub|ppk)$')) { throw 'Specify an existing OpenSSH private key.' }
            if ($identity) { $identity=(Resolve-Path -LiteralPath $identity).ProviderPath; $opts+=@('-i',$identity,'-o','IdentitiesOnly=yes') }
        }
        $opts+=@('-p',$port); $target="$user@$Server"
    }
    if ($Saved -and $Saved.HostName -and ($Saved.HostName -ne $hostName -or $Saved.Port -ne $port -or $Saved.SshUser -ne $user)) {
        Write-Warning "Registry connection: $($Saved.SshUser)@$($Saved.HostName):$($Saved.Port); current: ${user}@${hostName}:$port"
        if (-not (Confirm-Yes 'Use the changed connection parameters?')) { return }
    }
    Write-Host "Connection: ${user}@${hostName}:$port"
    return [pscustomobject]@{ Target=$target; Options=$opts; HostName=$hostName; User=$user; Port=[string]$port; Known=$profile.Known; Identity=$identity; Server=$Server; Auth='unknown'; LastFailure='' }
}
# Optional personal SSH setup. This operates as the authenticated SSH user,
# never as sudo, and never replaces an existing authorized_keys file.
$OwnKeyCode = @'
set -eu
umask 077
export LC_ALL=C
key=$(printf '%s' "$1" | base64 -d)
[[ $key =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\ [A-Za-z0-9+/]+={0,2}$ ]] || { echo '[ERROR] Invalid public key.' >&2; exit 1; }
ssh-keygen -lf /dev/stdin <<< "$key" >/dev/null
home=$(getent passwd "$(id -un)" | cut -d: -f6)
[[ $home == /* && $home != / && -d $home && ! -L $home && $(stat -c %u "$home") == $(id -u) ]] || { echo '[ERROR] Unsafe home directory.' >&2; exit 1; }
cd -- "$home"
[[ ! -L .ssh ]] || { echo '[ERROR] Symlink .ssh; manual review required.' >&2; exit 1; }
mkdir -p .ssh
[[ -d .ssh && $(stat -c %u .ssh) == $(id -u) ]] || { echo '[ERROR] Unsafe .ssh directory.' >&2; exit 1; }
chmod 700 .ssh
f=.ssh/authorized_keys
[[ ! -L $f ]] || { echo '[ERROR] Symlink authorized_keys; manual review required.' >&2; exit 1; }
if [[ -e $f ]]; then
    [[ -f $f && $(stat -c %u "$f") == $(id -u) && $(stat -c %h "$f") == 1 ]] || { echo '[ERROR] Unsafe authorized_keys file.' >&2; exit 1; }
fi
exec 9>>"$f"
flock -x 9
chmod 600 "$f"
read -r type blob <<< "$key"
# Detect the same key even when an existing entry has restrictions or a comment.
if awk -v t="$type" -v b="$blob" '$1 !~ /^#/ { for(i=1;i<NF;i++) if($i==t && $(i+1)==b) found=1 } END {exit !found}' "$f"; then
    echo '[OK] Public key already present; existing entry and restrictions retained.'
else
    printf '\n%s\n' "$key" >&9
    echo '[OK] Personal public key appended; existing keys retained.'
fi
if command -v restorecon >/dev/null; then restorecon -F -- .ssh "$f" || echo '[WARNING] Could not restore SELinux context.' >&2; fi
'@
$OwnKeyCode=$OwnKeyCode.Replace("`r",'')
function Check-Interrupted([long]$Code) {
    if ($Code -in @(130,143,-1073741510,3221225786)) { Write-Host 'Interrupted.'; exit 130 }
}
# Start-Process accepts a Windows command-line string, not an argv array.
# Quote every argument, including backslashes preceding quotes and closing quotes.
function ConvertTo-WindowsArgument([string]$Argument) {
    return ('"' + ($Argument -replace '(\\*)"', '$1$1\"' -replace '(\\+)
        $debug=[IO.File]::ReadAllText($debugFile)
        $auth='unknown'; $failure=''
        if ($debug -match '(?m)(?:Authenticated to .* using "([^"\r\n]+)"|Authentication succeeded \(([^)]+)\))') {
            if ($Matches[1]) { $auth=$Matches[1] } else { $auth=$Matches[2] }
        }
        if ($code -eq 255) {
            if ($debug -match 'REMOTE HOST IDENTIFICATION HAS CHANGED|Offending .* key|Host key for .* has changed') {
                $failure='HostKeyChanged'
                Write-Warning 'Host key changed. Verify the server fingerprint independently before updating known_hosts.'
                foreach ($line in ($debug -split '\r?\n')) {
                    if ($line -match 'SHA256:|Offending .* key|Host key for .* has changed') { if ($line -notmatch '^debug\d+:') { Write-Host $line } }
                }
            } elseif ($debug -match 'Host key verification failed|No .* host key is known|host key is not trusted') {
                $failure='HostKey'; Write-Warning 'Host key verification failed. Verify the server identity and known_hosts.'
            } elseif ($debug -match 'timed out|Operation timeout') {
                $failure='Timeout'; Write-Warning 'SSH connection timed out.'
            } elseif ($debug -match 'Permission denied|Authentication failed|Too many authentication failures|No supported authentication methods') {
                $failure='Authentication'; Write-Warning 'SSH authentication failed.'
            } elseif ($debug -match 'Connection refused|Could not resolve hostname|No route to host|Network is unreachable|Connection reset|Connection closed') {
                $failure='Connection'; Write-Warning 'SSH connection failed.'
            } else { $failure='Unknown'; Write-Warning 'SSH connection failed (exit 255).'
                foreach ($line in ($debug -split '\r?\n')) { if ($line -and $line -notmatch '^debug\d+:') { Write-Host $line } }
            }
            # Keep actionable OpenSSH diagnostics, but not verbose debug traces.
            foreach ($line in ($debug -split '\r?\n')) {
                if ($line -and $line -notmatch '^debug\d+:' -and $line -match 'Permission denied|timed out|Connection refused|Could not resolve|No route|Network is unreachable|Connection reset|Connection closed|Host key verification failed|Bad configuration|Bad owner|Load key|Too many authentication') { Write-Host $line }
            }
        }
        $Connection.Auth=$auth; $Connection.LastFailure=$failure
        return [pscustomobject]@{ Code=$code; Lines=$lines; Auth=$auth; Failure=$failure }
    } finally {
        Remove-Item -LiteralPath $debugFile -Force -ErrorAction SilentlyContinue
        if ($outputFile) { Remove-Item -LiteralPath $outputFile -Force -ErrorAction SilentlyContinue }
    }
}
function Read-OwnPublicKey($Connection,$EmployeeKey,[switch]$ChooseManually) {
    $sshDir=Join-Path $env:USERPROFILE '.ssh'
    $paths=@()
    if (Test-Path -LiteralPath $sshDir -PathType Container) {
        $paths=@(Get-ChildItem -LiteralPath $sshDir -Filter '*.pub' -File | Sort-Object Name | ForEach-Object { $_.FullName })
    }
    if ($Connection.Identity -and (Test-Path -LiteralPath ($Connection.Identity+'.pub') -PathType Leaf)) {
        $paths=@($paths+($Connection.Identity+'.pub') | Select-Object -Unique)
    }
    if ($paths.Count -eq 1 -and -not $ChooseManually) {
        $file=$paths[0]
    } else {
        Write-Host 'YOUR public SSH keys (not employee keys):'
        $default=-1
        for ($i=0; $i -lt $paths.Count; $i++) {
            Write-Host ('{0}. {1}' -f ($i+1),$paths[$i])
            if ($Connection.Identity -and $paths[$i] -eq ($Connection.Identity+'.pub')) { $default=$i+1 }
        }
        if ($default -lt 0 -and $paths.Count -eq 1) { $default=1 }
        Write-Host ('{0}. Enter a public key file path' -f ($paths.Count+1))
        Write-Host '0. Back'
        $n=Select-Number 'Select YOUR public key' ($paths.Count+1) $default
        if ($n -eq 0) { return }
        if ($n -eq ($paths.Count+1)) { $file=(Read-Host 'Path to YOUR .pub file').Trim().Trim('"') }
        else { $file=$paths[$n-1] }
    }
    if ($file -notmatch '\.pub$' -or -not (Test-Path -LiteralPath $file -PathType Leaf)) { Write-Warning 'Select an existing .pub file.'; return }
    $file=(Resolve-Path -LiteralPath $file).ProviderPath
    $lines=@(Get-Content -LiteralPath $file | Where-Object { $_.Trim() })
    if ($lines.Count -ne 1 -or $lines[0] -cnotmatch '^\s*(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/]+={0,2})(\s+.*)?$') { Write-Warning 'Expected one OpenSSH public key.'; return }
    $material=$Matches[1]+' '+$Matches[3]+"`n"
    $finger=@(& ssh-keygen.exe -lf $file)
    if ($LASTEXITCODE -ne 0 -or $finger.Count -ne 1 -or $finger[0] -notmatch '^\d+\s+(SHA256:[A-Za-z0-9+/=]+)\s') { Write-Warning 'Invalid public key.'; return }
    $fp=$Matches[1]
    if ($EmployeeKey -and $EmployeeKey.Fingerprint -eq $fp) { Write-Warning 'This is the selected employee key, not your personal key. No changes.'; return }
    foreach ($person in $script:Registry.Users.Values) {
        if ($person.KeyFingerprint -eq $fp -or @($person.Servers.Values | Where-Object { $_.Fingerprint -eq $fp }).Count) { Write-Warning 'This key is registered to a managed employee. No changes.'; return }
    }
    $private=$file.Substring(0,$file.Length-4)
    if (-not (Test-Path -LiteralPath $private -PathType Leaf)) { $private='' }
    return [pscustomobject]@{ File=$file; Fingerprint=$fp; Description=$finger[0]; PrivatePath=$private; Payload=[Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($material)) }
}
function Add-OwnPublicKey($Connection,$key) {
    if (-not $key) { return }
    $opts=$Connection.Options; $target=$Connection.Target
    $cmd="tr -d '\r' | bash -s -- '$($key.Payload)'"
    $ErrorActionPreference='Continue'
    $r=Invoke-LoggedSsh $Connection $cmd $OwnKeyCode
    foreach ($line in $r.Lines) { Write-Host $line }
    if ($r.Code -ne 0) { Write-Warning "Personal key operation failed (exit $($r.Code))."; return }
    # Test the selected fingerprint, rather than merely testing that some key works.
    $debugFile=[IO.Path]::GetTempFileName()
    try {
        $testOpts=@('-o','BatchMode=yes','-o','PreferredAuthentications=publickey','-o','ControlMaster=no','-o','ControlPath=none')
        if ($key.PrivatePath) { $testOpts+=@('-i',$key.PrivatePath) }
        $who=@(& ssh.exe @testOpts @opts -T -v -E $debugFile $target 'id -un')
        $code=$LASTEXITCODE; Check-Interrupted $code
        $debug=[IO.File]::ReadAllText($debugFile)
        $accepted=$debug -match ('(?m)Server accepts key: [^\r\n]*' + [regex]::Escape($key.Fingerprint) + '(?=\s|$)')
        $publicAuth=$debug -match '(?m)(Authenticated to .* using "publickey"|Authentication succeeded \(publickey\))'
        if ($code -eq 0 -and $accepted -and $publicAuth -and @($who | Where-Object { $_ -ceq $Connection.User }).Count) {
            $Connection.Auth='publickey'
            Write-Host '[OK] Login with your selected key verified without a password prompt.'
            if ($key.PrivatePath -and $Connection.Identity -ne $key.PrivatePath) {
                # Use the verified identity for subsequent sessions, including manual retries.
                $remaining=@()
                for ($i=0; $i -lt $Connection.Options.Count; $i++) {
                    if ($Connection.Options[$i] -eq '-i') { $i++; continue }
                    $remaining+=@($Connection.Options[$i])
                }
                $Connection.Identity=$key.PrivatePath
                $Connection.Options=@('-i',$key.PrivatePath)+$remaining
            }
        } else { Write-Warning 'Key is present, but a separate login with this exact key could not be verified. Check your private key or ssh-agent. Existing access was retained.' }
    } finally { Remove-Item -LiteralPath $debugFile -Force -ErrorAction SilentlyContinue }
}
function Save-SshProfile($Connection) {
    $alias=$Connection.Server
    if ($alias -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$') { throw 'Invalid SSH alias.' }
    if ((Get-SshProfile $alias).Known) { throw 'A matching SSH profile already exists; it will not be overwritten.' }
    if ($Connection.HostName -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*$' -or $Connection.User -notmatch '^[A-Za-z_][A-Za-z0-9_.-]*$' -or $Connection.Port -notmatch '^\d{1,5}$') { throw 'Connection cannot be safely written to SSH config.' }
    $dir=Join-Path $env:USERPROFILE '.ssh'
    if (-not (Test-Path -LiteralPath $dir)) { $null=New-Item -ItemType Directory -Path $dir }
    $config=Join-Path $dir 'config'
    $exists=Test-Path -LiteralPath $config
    if ($exists) {
        $item=Get-Item -LiteralPath $config -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'SSH config is not a regular file.' }
    }
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $original=''; if ($exists) { $original=[IO.File]::ReadAllText($config,$utf8) }
    $block="Host $alias`n    HostName $($Connection.HostName)`n    User $($Connection.User)`n    Port $($Connection.Port)`n"
    if ($Connection.Identity) {
        $path=$Connection.Identity.Replace('\','/')
        if ($path -match '["\r\n%$]') { throw 'Identity path contains unsupported SSH configuration characters.' }
        $block+='    IdentityFile "'+$path+'"'+"`n"
    }
    # Prepend so Host * defaults do not override the new specific values.
    $new=$block+"`n"+$original
    $tmp=Join-Path $dir ('.admin-manage-'+[guid]::NewGuid().ToString('N')+'.tmp')
    $backup=$config+'.bak.'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmssfff')+'.'+[guid]::NewGuid().ToString('N').Substring(0,8)
    $installed=$false
    try {
        [IO.File]::WriteAllText($tmp,$new,$utf8)
        if ($exists) {
            if ([IO.File]::ReadAllText($config,$utf8) -cne $original) { throw 'SSH config changed while preparing the entry; retry.' }
            [IO.File]::Replace($tmp,$config,$backup)
        } else { [IO.File]::Move($tmp,$config) }
        $installed=$true
        $effective=Get-SshProfile $alias
        if (-not $effective.Known -or $effective.HostName -ne $Connection.HostName -or $effective.User -ne $Connection.User -or $effective.Port -ne $Connection.Port) { throw 'New SSH profile did not resolve to the expected connection.' }
        if ($Connection.Identity) {
            $effectiveLines=@(& ssh.exe -G -T $alias)
            Check-Interrupted $LASTEXITCODE
            if ($LASTEXITCODE -ne 0) { throw 'Could not verify the IdentityFile setting.' }
            $identityLines=@($effectiveLines | Where-Object { $_ -match '^identityfile\s+' } | ForEach-Object { ($_ -replace '^identityfile\s+','').Trim('"').Replace('\','/') })
            if ($identityLines -notcontains $path) { throw 'New SSH profile did not retain the selected IdentityFile.' }
        }
        Write-Host "[OK] SSH profile saved: $alias"
        if ($exists) { Write-Host "Backup: $backup" }
    } catch {
        if ($installed -and (Test-Path -LiteralPath $config) -and [IO.File]::ReadAllText($config,$utf8) -ceq $new) {
            if ($exists) { [IO.File]::Copy($backup,$config,$true) } else { [IO.File]::Delete($config) }
            Write-Warning 'SSH configuration restored.'
        } elseif ($installed) { Write-Warning "SSH configuration changed concurrently. Review $config and backup $backup." }
        throw
    } finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force } }
}
function Offer-PersonalSetup($Connection,$EmployeeKey,[string]$EmployeeLogin='', [switch]$Explicit) {
    if ($EmployeeLogin -and $Connection.User -eq $EmployeeLogin) { Write-Warning 'Personal key setup skipped for the employee account.'; return }
    if ($script:Registry.Users.ContainsKey($Connection.User)) { Write-Warning 'Personal key setup skipped for a registered managed employee account.'; return }
    $needKey=$Connection.Auth -ne 'publickey'
    $needProfile=-not $Connection.Known
    if (-not $needKey) { Write-Host '[OK] SSH public-key authentication already works.' }
    elseif ($Connection.Auth -in @('password','keyboard-interactive')) { Write-Host 'SSH used password or interactive authentication.' }
    else { Write-Host 'SSH public-key authentication could not be confirmed.' }
    # Explicit setup can also append another key to an existing working profile.
    $chooseAnother=$Explicit -and -not $needKey -and -not $needProfile
    if (-not $needKey -and -not $needProfile -and -not $chooseAnother) { return }
    $key=$null
    if ($needKey -or $chooseAnother) {
        $key=Read-OwnPublicKey $Connection $EmployeeKey -ChooseManually:$chooseAnother
        if ($key) {
            Write-Host "Your public key: $($key.File)"
            Write-Host "Fingerprint: $($key.Description)"
        }
    }
    $add=$false; $save=$false
    if ($key -and $needProfile) {
        # One consent for both operations; profile save remains independent of key installation.
        $prompt="Append your public key to $($Connection.User)@$($Connection.HostName) and save SSH profile $($Connection.Server)?"
        if (Confirm-Yes $prompt) { $add=$true; $save=$true }
    } elseif ($key) {
        $add=Confirm-Yes "Append this key to $($Connection.User)@$($Connection.HostName) if absent?"
    } elseif ($needProfile) {
        $answer=(Read-Host "Save this connection to SSH config as $($Connection.Server)? [Y/n]").Trim()
        $save= -not $answer -or $answer -match '^[yY]$'
    }
    if ($add) {
        try { Add-OwnPublicKey $Connection $key }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning $_.Exception.Message }
    }
    if ($save) {
        try { Save-SshProfile $Connection; $Connection.Known=$true }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning $_.Exception.Message }
    }
    if ($Connection.Auth -ne 'publickey') { Write-Warning 'Subsequent SSH operations may ask for your password again.' }
}
function Offer-ManualConnection($Connection) {
    if ($Connection.LastFailure -notin @('Authentication','Timeout','Connection','Unknown')) { return }
    if (-not (Confirm-Yes 'Retry with manual SSH connection settings?')) { return }
    $saved=@{ HostName=$Connection.HostName; SshUser=$Connection.User; Port=$Connection.Port }
    return (Connect-Profile $Connection.Server $saved -Manual)
}
function Configure-PersonalConnection {
    $server=(Read-Host 'Server name, IP or SSH alias (0 - back)').Trim()
    if ($server -eq '0') { return }
    if ($server -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$') { Write-Warning 'Invalid server name or alias.'; return }
    try {
        $conn=Connect-Profile $server $null
        if (-not $conn) { return }
        $r=Invoke-LoggedSsh $conn 'id -un'
        if ($r.Code -eq 255) {
            $manual=Offer-ManualConnection $conn
            if ($manual) { $conn=$manual; $r=Invoke-LoggedSsh $conn 'id -un' }
        }
        if ($r.Code -ne 0 -or -not @($r.Lines | Where-Object { $_ -ceq $conn.User }).Count) { Write-Warning 'Could not verify the SSH login.'; return }
        Write-Host '[OK] SSH connection established.'
        Offer-PersonalSetup $conn $null -Explicit
    } catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { Write-Warning $_.Exception.Message }
}

function Invoke-Remote($Connection,[string]$Action,[string]$Login,[string]$Token='', [string]$Key='', [switch]$DeferOutput) {
    # All arguments are fixed tokens, validated names, hex digests or base64. Only public key material is sent.
    $group=$script:Registry.Group
    $argsRemote="'$Action' '$Login' '$Token' '$Key' '$group'"
    $cmd="tr -d '\r' | (if [ `$(id -u) -eq 0 ]; then exec bash -s -- $argsRemote; else exec sudo -n --preserve-env=SSH_CONNECTION bash -s -- $argsRemote; fi)"
    $r=Invoke-LoggedSsh $Connection $cmd $RemoteCode
    if (-not $DeferOutput) { foreach ($line in $r.Lines) { if ($line -notmatch '^LAM_') { Write-Host $line } } }
    return $r
}
function Inspect-Account($Connection,[string]$Login,[string]$Payload='', [switch]$SetupPersonal,$EmployeeKey) {
    $r=Invoke-Remote $Connection 'inspect' $Login '' $Payload -DeferOutput:$SetupPersonal
    if ($SetupPersonal) {
        # The first inspection also establishes SSH authentication. Offer setup before
        # handling the employee inspection result, even if the remote command failed.
        if ($r.Code -eq 0 -or $r.Auth -in @('publickey','password','keyboard-interactive')) {
            Write-Host '[OK] SSH connection established.'
            Offer-PersonalSetup $Connection $EmployeeKey $Login
        }
        foreach ($line in $r.Lines) { if ($line -notmatch '^LAM_') { Write-Host $line } }
    }
    if ($r.Code -ne 0) { throw "Remote inspection failed (exit $($r.Code))." }
    $state=''; $token=''; $origin=''; $same=$false; $health=$false; $fps=@()
    foreach ($line in $r.Lines) {
        if ($line -cmatch '^LAM_STATE=(new|active|revoked|quarantine|unmanaged)$') { $state=$Matches[1] }
        elseif ($line -cmatch '^LAM_TOKEN=([0-9a-f]{64})$') { $token=$Matches[1] }
        elseif ($line -cmatch '^LAM_ORIGIN=(local|external)$') { $origin=$Matches[1] }
        elseif ($line -ceq 'LAM_SAME=1') { $same=$true }
        elseif ($line -ceq 'LAM_HEALTH=1') { $health=$true }
        elseif ($line -cmatch '^LAM_FP=(SHA256:[A-Za-z0-9+/=]+)$') { $fps+=@($Matches[1]) }
    }
    if (-not $state -or -not $token) { throw 'Unexpected server response; no change attempted.' }
    return [pscustomobject]@{ State=$state; Token=$token; Origin=$origin; Same=$same; Healthy=$health; Fingerprints=($fps -join ', ') }
}
function Get-Record([string]$Login,[string]$Server) {
    if ($script:Registry.Users.ContainsKey($Login) -and $script:Registry.Users[$Login].Servers.ContainsKey($Server)) { return $script:Registry.Users[$Login].Servers[$Server] }
}
function Set-Record([string]$Login,[string]$Server,$Connection,[string]$State,[string]$Fingerprint,[string]$Detail,$Key=$null) {
    if (-not $script:Registry.Users.ContainsKey($Login)) { $script:Registry.Users[$Login]=@{ KeyFile=''; KeyFingerprint=''; Servers=@{} } }
    $person=$script:Registry.Users[$Login]
    if ($Key -and $State -eq 'Active') { $person.KeyFile=$Key.File; $person.KeyFingerprint=$Key.Fingerprint }
    $old=Get-Record $Login $Server
    $r=@{ State=$State; Fingerprint=$Fingerprint; LastAttempt=[DateTime]::UtcNow.ToString('o'); Detail=$Detail; HostName=''; Port=''; SshUser=''; LastGranted=''; LastRevoked='' }
    if ($old) {
        foreach ($f in @('HostName','Port','SshUser','LastGranted','LastRevoked')) { $r[$f]=[string]$old[$f] }
    }
    if ($Connection) { $r.HostName=$Connection.HostName; $r.Port=$Connection.Port; $r.SshUser=$Connection.User }
    if ($State -eq 'Active' -and (-not $old -or $old.State -ne 'Active' -or -not $r.LastGranted)) { $r.LastGranted=$r.LastAttempt }
    if ($State -eq 'Revoked' -and (-not $old -or $old.State -ne 'Revoked' -or -not $r.LastRevoked)) { $r.LastRevoked=$r.LastAttempt }
    $person.Servers[$Server]=$r
    Save-Registry
}
function Process-Server([string]$Action,[string]$Login,[string]$Server,$Key) {
    $old=Get-Record $Login $Server
    $conn=Connect-Profile $Server $old
    if (-not $conn) { return 'Skipped' }
    $payload=''; if ($Key) { $payload=$Key.Payload }
    $setupPersonal=$Action -in @('grant','update')
    try { $check=Inspect-Account $conn $Login $payload -SetupPersonal:$setupPersonal -EmployeeKey $Key }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch {
        $manual=Offer-ManualConnection $conn
        if (-not $manual) { throw }
        $conn=$manual
        $check=Inspect-Account $conn $Login $payload -SetupPersonal:$setupPersonal -EmployeeKey $Key
    }
    Write-Host "Account state: $($check.State)"
    if ($Action -eq 'check') {
        if ($check.State -eq 'active' -and $check.Healthy -and $check.Fingerprints) {
            if ($old -and $old.Fingerprint -and $old.Fingerprint -ne $check.Fingerprints) { Write-Warning 'Server key differs from registry.'; return 'Failed' }
            Write-Host '[OK] Managed policy and key present. This is not a real employee login test.'; return 'OK'
        }
        if ($check.State -eq 'revoked' -and $check.Healthy -and $old -and $old.State -eq 'Revoked') { Write-Host '[OK] Managed access is revoked.'; return 'OK' }
        if ($check.Origin -eq 'external') { Write-Warning 'Existing non-local account (NSS/directory service); not covered by the local-account policy. Registry not changed.' }
        else { Write-Warning 'Unexpected account or policy state. Registry not changed.' }
        return 'Failed'
    }
    if ($check.State -eq 'unmanaged') {
        if ($check.Origin -eq 'external') {
            Write-Warning 'Existing non-local account (NSS/directory service). Employee account unchanged. Manage its privileges through the appropriate directory policy; local account lifecycle operations are not supported.'
        } else {
            Write-Warning 'Existing unmanaged local account. Employee account unchanged.'
        }
        return 'Failed'
    }
    $op=$Action
    if ($Action -eq 'revoke') {
        if ($check.State -eq 'new') { Write-Warning 'Account absent. No revocation performed; review this server manually.'; return 'Failed' }
        # Revoked accounts may have incomplete cleanup; run idempotent revocation again.
    } elseif ($check.State -eq 'active') {
        if (-not $check.Healthy) { Write-Warning 'Managed policy is not healthy. No changes.'; return 'Failed' }
        if ($check.Same) {
            Set-Record $Login $Server $conn 'Active' $Key.Fingerprint 'Existing access verified' $Key
            Write-Host '[OK] Key matches; no changes.'; return 'OK'
        }
        Write-Host "New fingerprint: $($Key.Fingerprint)"
        Write-Warning 'The current authorized_keys file will be replaced.'
        if (-not (Confirm-Yes "Replace the key for $Login on ${Server}?")) { return 'Skipped' }
        $op='update'
    } elseif ($Action -eq 'update') {
        Write-Warning 'Key update requires an active managed account. Use grant/restore instead.'; return 'Failed'
    } elseif ($check.State -in @('revoked','quarantine')) {
        if (-not (Confirm-Yes "Restore access for $Login on ${Server}?")) { return 'Skipped' }
    }
    # Persist the intention before mutation, so an interruption cannot hide an uncertain server.
    $fp=$check.Fingerprints
    if ($op -ne 'revoke') { $fp=$Key.Fingerprint }
    Set-Record $Login $Server $conn 'Pending' $fp "$op started; verify if interrupted"
    $r=Invoke-Remote $conn $op $Login $check.Token $payload
    if ($r.Code -ne 0) {
        Set-Record $Login $Server $conn 'Pending' $fp "$op failed (exit $($r.Code)); manual verification needed"
        Write-Warning "Operation failed (exit $($r.Code)). Continuing with the next server."; return 'Failed'
    }
    # Confirm the resulting server state; SSH could be interrupted after applying a change.
    $after=Inspect-Account $conn $Login $payload
    if ($op -eq 'revoke') {
        if ($after.State -ne 'revoked' -or -not $after.Healthy) { throw 'Revocation could not be verified; entry remains pending.' }
        Set-Record $Login $Server $conn 'Revoked' '' 'Managed revocation verified'
    } else {
        if ($after.State -ne 'active' -or -not $after.Healthy -or -not $after.Same) { throw 'Grant/update could not be verified; entry remains pending.' }
        Set-Record $Login $Server $conn 'Active' $Key.Fingerprint "$op verified" $Key
    }
    return 'OK'
}
function Show-Registry {
    if (-not $script:Registry.Users.Count) { Write-Host 'Registry is empty.'; return }
    foreach ($name in @($script:Registry.Users.Keys | Sort-Object)) {
        Write-Host "`n$name"
        $person=$script:Registry.Users[$name]
        foreach ($server in @($person.Servers.Keys | Sort-Object)) {
            $r=$person.Servers[$server]
            Write-Host ('  {0,-22} {1,-9} {2}  {3}' -f $server,$r.State,$r.LastAttempt,$r.Fingerprint)
            if ($r.State -eq 'Pending') { Write-Host "    $($r.Detail)" }
        }
    }
}
# Prevent concurrent writers without leaving an extra persistent settings file.
$hashProvider=[Security.Cryptography.SHA256]::Create()
try { $lockHash=[BitConverter]::ToString($hashProvider.ComputeHash([Text.Encoding]::UTF8.GetBytes($RegistryPath.ToLowerInvariant()))).Replace('-','') } finally { $hashProvider.Dispose() }
$mutex=[Threading.Mutex]::new($false,"Local\LinuxAdminManage-$lockHash")
$locked=$false
try {
    try { $locked=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked=$true }
    if (-not $locked) { throw 'Another instance is using this registry.' }
    Write-Host '=== Linux administrator management v3.4.0 ==='
    Write-Host 'Ctrl+C - exit. Employee private keys are never requested or transferred.'
    Init-Registry
    while ($true) {
        Write-Host "`n1. Grant / restore access"
        Write-Host '2. Update SSH key'
        Write-Host '3. Revoke access'
        Write-Host '4. Show registry'
        Write-Host '5. Check access on servers (read-only)'
        Write-Host '6. Configure my SSH connection / public key'
        Write-Host '0. Exit | Ctrl+C - exit'
        $choice=Select-Number 'Select action' 6
        if ($choice -eq 6) { Configure-PersonalConnection; continue }
        if ($choice -eq 0) { return }
        if ($choice -eq 4) { Show-Registry; continue }
        $action=@{1='grant';2='update';3='revoke';5='check'}[$choice]
        $login=Choose-Login $action; if (-not $login) { continue }
        $key=$null
        if ($action -in @('grant','update')) { $key=Select-Key $login; if (-not $key) { continue } }
        $servers=@(Choose-Servers $login $action); if (-not $servers.Count) { continue }
        if ($action -eq 'revoke') {
            Write-Host "Revoke $login on: $($servers -join ', ')"
            Write-Host 'Managed SSH keys and sudo access will be removed; account and home will be retained. Active user sessions will be terminated where possible.'
            if (-not (Confirm-Yes 'Confirm revocation?')) { continue }
        }
        do {
            $failed=@(); $ok=0; $skipped=0; $i=0
            foreach ($server in $servers) {
                $i++; Write-Host "`n[$i/$($servers.Count)] $server"
                try {
                    $status=Process-Server $action $login $server $key
                    if ($status -eq 'OK') { $ok++ } elseif ($status -eq 'Skipped') { $skipped++ } else { $failed+=@($server) }
                } catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch [System.IO.IOException] { throw }
                catch {
                    Write-Warning $_.Exception.Message
                    $failed+=@($server)
                    # No mutation is made after an exception. Existing registry entries stay tracked.
                }
            }
            Write-Host "`nCompleted: $ok; failed: $($failed.Count); skipped: $skipped."
            if ($failed.Count) { Write-Host "Failed servers: $($failed -join ', ')" }
            if ($failed.Count -and (Confirm-Yes 'Retry failed servers only?')) { $servers=$failed } else { break }
        } while ($true)
    }
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
, '$1$1') + '"')
}
function Invoke-LoggedSsh($Connection,[string]$Command,[string]$InputCode='') {
    $debugFile=[IO.Path]::GetTempFileName()
    $outputFile=$null
    try {
        $outputFile=[IO.Path]::GetTempFileName()
        $opts=$Connection.Options; $target=$Connection.Target
        # Disable connection reuse so the debug log reflects actual authentication.
        $logOpts=@('-o','ControlMaster=no','-o','ControlPath=none','-v','-E',$debugFile)
        if ($InputCode) {
            # Send the script as a shell-safe command argument instead of replacing
            # ssh.exe stdin. The console remains available for host-key and auth prompts.
            $payload=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($InputCode))
            $Command="printf '%s' '$payload' | base64 -d | ($Command)"
        }
        $sshArgs=@($logOpts)+@($opts)+@('-T',$target,$Command)
        $commandLine=($sshArgs | ForEach-Object { ConvertTo-WindowsArgument $_ }) -join ' '
        if ($commandLine.Length -gt 30000) { throw 'SSH command exceeds the safe Windows command-line length. No remote command was started.' }
        # Capture only remote stdout. Keep stdin and stderr attached to the existing console.
        $process=Start-Process -FilePath 'ssh.exe' -ArgumentList $commandLine -NoNewWindow -Wait -PassThru -RedirectStandardOutput $outputFile -ErrorAction Stop
        $code=$process.ExitCode; Check-Interrupted $code
        $lines=@([IO.File]::ReadAllLines($outputFile,[Text.Encoding]::UTF8))
        $debug=[IO.File]::ReadAllText($debugFile)
        $auth='unknown'; $failure=''
        if ($debug -match '(?m)(?:Authenticated to .* using "([^"\r\n]+)"|Authentication succeeded \(([^)]+)\))') {
            if ($Matches[1]) { $auth=$Matches[1] } else { $auth=$Matches[2] }
        }
        if ($code -eq 255) {
            if ($debug -match 'REMOTE HOST IDENTIFICATION HAS CHANGED|Offending .* key|Host key for .* has changed') {
                $failure='HostKeyChanged'
                Write-Warning 'Host key changed. Verify the server fingerprint independently before updating known_hosts.'
                foreach ($line in ($debug -split '\r?\n')) {
                    if ($line -match 'SHA256:|Offending .* key|Host key for .* has changed') { if ($line -notmatch '^debug\d+:') { Write-Host $line } }
                }
            } elseif ($debug -match 'Host key verification failed|No .* host key is known|host key is not trusted') {
                $failure='HostKey'; Write-Warning 'Host key verification failed. Verify the server identity and known_hosts.'
            } elseif ($debug -match 'timed out|Operation timeout') {
                $failure='Timeout'; Write-Warning 'SSH connection timed out.'
            } elseif ($debug -match 'Permission denied|Authentication failed|Too many authentication failures|No supported authentication methods') {
                $failure='Authentication'; Write-Warning 'SSH authentication failed.'
            } elseif ($debug -match 'Connection refused|Could not resolve hostname|No route to host|Network is unreachable|Connection reset|Connection closed') {
                $failure='Connection'; Write-Warning 'SSH connection failed.'
            } else { $failure='Unknown'; Write-Warning 'SSH connection failed (exit 255).'
                foreach ($line in ($debug -split '\r?\n')) { if ($line -and $line -notmatch '^debug\d+:') { Write-Host $line } }
            }
            # Keep actionable OpenSSH diagnostics, but not verbose debug traces.
            foreach ($line in ($debug -split '\r?\n')) {
                if ($line -and $line -notmatch '^debug\d+:' -and $line -match 'Permission denied|timed out|Connection refused|Could not resolve|No route|Network is unreachable|Connection reset|Connection closed|Host key verification failed|Bad configuration|Bad owner|Load key|Too many authentication') { Write-Host $line }
            }
        }
        $Connection.Auth=$auth; $Connection.LastFailure=$failure
        return [pscustomobject]@{ Code=$code; Lines=$lines; Auth=$auth; Failure=$failure }
    } finally { Remove-Item -LiteralPath $debugFile -Force -ErrorAction SilentlyContinue }
}
function Read-OwnPublicKey($Connection,$EmployeeKey,[switch]$ChooseManually) {
    $sshDir=Join-Path $env:USERPROFILE '.ssh'
    $paths=@()
    if (Test-Path -LiteralPath $sshDir -PathType Container) {
        $paths=@(Get-ChildItem -LiteralPath $sshDir -Filter '*.pub' -File | Sort-Object Name | ForEach-Object { $_.FullName })
    }
    if ($Connection.Identity -and (Test-Path -LiteralPath ($Connection.Identity+'.pub') -PathType Leaf)) {
        $paths=@($paths+($Connection.Identity+'.pub') | Select-Object -Unique)
    }
    if ($paths.Count -eq 1 -and -not $ChooseManually) {
        $file=$paths[0]
    } else {
        Write-Host 'YOUR public SSH keys (not employee keys):'
        $default=-1
        for ($i=0; $i -lt $paths.Count; $i++) {
            Write-Host ('{0}. {1}' -f ($i+1),$paths[$i])
            if ($Connection.Identity -and $paths[$i] -eq ($Connection.Identity+'.pub')) { $default=$i+1 }
        }
        if ($default -lt 0 -and $paths.Count -eq 1) { $default=1 }
        Write-Host ('{0}. Enter a public key file path' -f ($paths.Count+1))
        Write-Host '0. Back'
        $n=Select-Number 'Select YOUR public key' ($paths.Count+1) $default
        if ($n -eq 0) { return }
        if ($n -eq ($paths.Count+1)) { $file=(Read-Host 'Path to YOUR .pub file').Trim().Trim('"') }
        else { $file=$paths[$n-1] }
    }
    if ($file -notmatch '\.pub$' -or -not (Test-Path -LiteralPath $file -PathType Leaf)) { Write-Warning 'Select an existing .pub file.'; return }
    $file=(Resolve-Path -LiteralPath $file).ProviderPath
    $lines=@(Get-Content -LiteralPath $file | Where-Object { $_.Trim() })
    if ($lines.Count -ne 1 -or $lines[0] -cnotmatch '^\s*(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/]+={0,2})(\s+.*)?$') { Write-Warning 'Expected one OpenSSH public key.'; return }
    $material=$Matches[1]+' '+$Matches[3]+"`n"
    $finger=@(& ssh-keygen.exe -lf $file)
    if ($LASTEXITCODE -ne 0 -or $finger.Count -ne 1 -or $finger[0] -notmatch '^\d+\s+(SHA256:[A-Za-z0-9+/=]+)\s') { Write-Warning 'Invalid public key.'; return }
    $fp=$Matches[1]
    if ($EmployeeKey -and $EmployeeKey.Fingerprint -eq $fp) { Write-Warning 'This is the selected employee key, not your personal key. No changes.'; return }
    foreach ($person in $script:Registry.Users.Values) {
        if ($person.KeyFingerprint -eq $fp -or @($person.Servers.Values | Where-Object { $_.Fingerprint -eq $fp }).Count) { Write-Warning 'This key is registered to a managed employee. No changes.'; return }
    }
    $private=$file.Substring(0,$file.Length-4)
    if (-not (Test-Path -LiteralPath $private -PathType Leaf)) { $private='' }
    return [pscustomobject]@{ File=$file; Fingerprint=$fp; Description=$finger[0]; PrivatePath=$private; Payload=[Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($material)) }
}
function Add-OwnPublicKey($Connection,$key) {
    if (-not $key) { return }
    $opts=$Connection.Options; $target=$Connection.Target
    $cmd="tr -d '\r' | bash -s -- '$($key.Payload)'"
    $ErrorActionPreference='Continue'
    $r=Invoke-LoggedSsh $Connection $cmd $OwnKeyCode
    foreach ($line in $r.Lines) { Write-Host $line }
    if ($r.Code -ne 0) { Write-Warning "Personal key operation failed (exit $($r.Code))."; return }
    # Test the selected fingerprint, rather than merely testing that some key works.
    $debugFile=[IO.Path]::GetTempFileName()
    try {
        $testOpts=@('-o','BatchMode=yes','-o','PreferredAuthentications=publickey','-o','ControlMaster=no','-o','ControlPath=none')
        if ($key.PrivatePath) { $testOpts+=@('-i',$key.PrivatePath) }
        $who=@(& ssh.exe @testOpts @opts -T -v -E $debugFile $target 'id -un')
        $code=$LASTEXITCODE; Check-Interrupted $code
        $debug=[IO.File]::ReadAllText($debugFile)
        $accepted=$debug -match ('(?m)Server accepts key: [^\r\n]*' + [regex]::Escape($key.Fingerprint) + '(?=\s|$)')
        $publicAuth=$debug -match '(?m)(Authenticated to .* using "publickey"|Authentication succeeded \(publickey\))'
        if ($code -eq 0 -and $accepted -and $publicAuth -and @($who | Where-Object { $_ -ceq $Connection.User }).Count) {
            $Connection.Auth='publickey'
            Write-Host '[OK] Login with your selected key verified without a password prompt.'
            if ($key.PrivatePath -and $Connection.Identity -ne $key.PrivatePath) {
                # Use the verified identity for subsequent sessions, including manual retries.
                $remaining=@()
                for ($i=0; $i -lt $Connection.Options.Count; $i++) {
                    if ($Connection.Options[$i] -eq '-i') { $i++; continue }
                    $remaining+=@($Connection.Options[$i])
                }
                $Connection.Identity=$key.PrivatePath
                $Connection.Options=@('-i',$key.PrivatePath)+$remaining
            }
        } else { Write-Warning 'Key is present, but a separate login with this exact key could not be verified. Check your private key or ssh-agent. Existing access was retained.' }
    } finally { Remove-Item -LiteralPath $debugFile -Force -ErrorAction SilentlyContinue }
}
function Save-SshProfile($Connection) {
    $alias=$Connection.Server
    if ($alias -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$') { throw 'Invalid SSH alias.' }
    if ((Get-SshProfile $alias).Known) { throw 'A matching SSH profile already exists; it will not be overwritten.' }
    if ($Connection.HostName -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*$' -or $Connection.User -notmatch '^[A-Za-z_][A-Za-z0-9_.-]*$' -or $Connection.Port -notmatch '^\d{1,5}$') { throw 'Connection cannot be safely written to SSH config.' }
    $dir=Join-Path $env:USERPROFILE '.ssh'
    if (-not (Test-Path -LiteralPath $dir)) { $null=New-Item -ItemType Directory -Path $dir }
    $config=Join-Path $dir 'config'
    $exists=Test-Path -LiteralPath $config
    if ($exists) {
        $item=Get-Item -LiteralPath $config -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'SSH config is not a regular file.' }
    }
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $original=''; if ($exists) { $original=[IO.File]::ReadAllText($config,$utf8) }
    $block="Host $alias`n    HostName $($Connection.HostName)`n    User $($Connection.User)`n    Port $($Connection.Port)`n"
    if ($Connection.Identity) {
        $path=$Connection.Identity.Replace('\','/')
        if ($path -match '["\r\n%$]') { throw 'Identity path contains unsupported SSH configuration characters.' }
        $block+='    IdentityFile "'+$path+'"'+"`n"
    }
    # Prepend so Host * defaults do not override the new specific values.
    $new=$block+"`n"+$original
    $tmp=Join-Path $dir ('.admin-manage-'+[guid]::NewGuid().ToString('N')+'.tmp')
    $backup=$config+'.bak.'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmssfff')+'.'+[guid]::NewGuid().ToString('N').Substring(0,8)
    $installed=$false
    try {
        [IO.File]::WriteAllText($tmp,$new,$utf8)
        if ($exists) {
            if ([IO.File]::ReadAllText($config,$utf8) -cne $original) { throw 'SSH config changed while preparing the entry; retry.' }
            [IO.File]::Replace($tmp,$config,$backup)
        } else { [IO.File]::Move($tmp,$config) }
        $installed=$true
        $effective=Get-SshProfile $alias
        if (-not $effective.Known -or $effective.HostName -ne $Connection.HostName -or $effective.User -ne $Connection.User -or $effective.Port -ne $Connection.Port) { throw 'New SSH profile did not resolve to the expected connection.' }
        if ($Connection.Identity) {
            $effectiveLines=@(& ssh.exe -G -T $alias)
            Check-Interrupted $LASTEXITCODE
            if ($LASTEXITCODE -ne 0) { throw 'Could not verify the IdentityFile setting.' }
            $identityLines=@($effectiveLines | Where-Object { $_ -match '^identityfile\s+' } | ForEach-Object { ($_ -replace '^identityfile\s+','').Trim('"').Replace('\','/') })
            if ($identityLines -notcontains $path) { throw 'New SSH profile did not retain the selected IdentityFile.' }
        }
        Write-Host "[OK] SSH profile saved: $alias"
        if ($exists) { Write-Host "Backup: $backup" }
    } catch {
        if ($installed -and (Test-Path -LiteralPath $config) -and [IO.File]::ReadAllText($config,$utf8) -ceq $new) {
            if ($exists) { [IO.File]::Copy($backup,$config,$true) } else { [IO.File]::Delete($config) }
            Write-Warning 'SSH configuration restored.'
        } elseif ($installed) { Write-Warning "SSH configuration changed concurrently. Review $config and backup $backup." }
        throw
    } finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force } }
}
function Offer-PersonalSetup($Connection,$EmployeeKey,[string]$EmployeeLogin='', [switch]$Explicit) {
    if ($EmployeeLogin -and $Connection.User -eq $EmployeeLogin) { Write-Warning 'Personal key setup skipped for the employee account.'; return }
    if ($script:Registry.Users.ContainsKey($Connection.User)) { Write-Warning 'Personal key setup skipped for a registered managed employee account.'; return }
    $needKey=$Connection.Auth -ne 'publickey'
    $needProfile=-not $Connection.Known
    if (-not $needKey) { Write-Host '[OK] SSH public-key authentication already works.' }
    elseif ($Connection.Auth -in @('password','keyboard-interactive')) { Write-Host 'SSH used password or interactive authentication.' }
    else { Write-Host 'SSH public-key authentication could not be confirmed.' }
    # Explicit setup can also append another key to an existing working profile.
    $chooseAnother=$Explicit -and -not $needKey -and -not $needProfile
    if (-not $needKey -and -not $needProfile -and -not $chooseAnother) { return }
    $key=$null
    if ($needKey -or $chooseAnother) {
        $key=Read-OwnPublicKey $Connection $EmployeeKey -ChooseManually:$chooseAnother
        if ($key) {
            Write-Host "Your public key: $($key.File)"
            Write-Host "Fingerprint: $($key.Description)"
        }
    }
    $add=$false; $save=$false
    if ($key -and $needProfile) {
        # One consent for both operations; profile save remains independent of key installation.
        $prompt="Append your public key to $($Connection.User)@$($Connection.HostName) and save SSH profile $($Connection.Server)?"
        if (Confirm-Yes $prompt) { $add=$true; $save=$true }
    } elseif ($key) {
        $add=Confirm-Yes "Append this key to $($Connection.User)@$($Connection.HostName) if absent?"
    } elseif ($needProfile) {
        $answer=(Read-Host "Save this connection to SSH config as $($Connection.Server)? [Y/n]").Trim()
        $save= -not $answer -or $answer -match '^[yY]$'
    }
    if ($add) {
        try { Add-OwnPublicKey $Connection $key }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning $_.Exception.Message }
    }
    if ($save) {
        try { Save-SshProfile $Connection; $Connection.Known=$true }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning $_.Exception.Message }
    }
    if ($Connection.Auth -ne 'publickey') { Write-Warning 'Subsequent SSH operations may ask for your password again.' }
}
function Offer-ManualConnection($Connection) {
    if ($Connection.LastFailure -notin @('Authentication','Timeout','Connection','Unknown')) { return }
    if (-not (Confirm-Yes 'Retry with manual SSH connection settings?')) { return }
    $saved=@{ HostName=$Connection.HostName; SshUser=$Connection.User; Port=$Connection.Port }
    return (Connect-Profile $Connection.Server $saved -Manual)
}
function Configure-PersonalConnection {
    $server=(Read-Host 'Server name, IP or SSH alias (0 - back)').Trim()
    if ($server -eq '0') { return }
    if ($server -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$') { Write-Warning 'Invalid server name or alias.'; return }
    try {
        $conn=Connect-Profile $server $null
        if (-not $conn) { return }
        $r=Invoke-LoggedSsh $conn 'id -un'
        if ($r.Code -eq 255) {
            $manual=Offer-ManualConnection $conn
            if ($manual) { $conn=$manual; $r=Invoke-LoggedSsh $conn 'id -un' }
        }
        if ($r.Code -ne 0 -or -not @($r.Lines | Where-Object { $_ -ceq $conn.User }).Count) { Write-Warning 'Could not verify the SSH login.'; return }
        Write-Host '[OK] SSH connection established.'
        Offer-PersonalSetup $conn $null -Explicit
    } catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { Write-Warning $_.Exception.Message }
}

function Invoke-Remote($Connection,[string]$Action,[string]$Login,[string]$Token='', [string]$Key='', [switch]$DeferOutput) {
    # All arguments are fixed tokens, validated names, hex digests or base64. Only public key material is sent.
    $group=$script:Registry.Group
    $argsRemote="'$Action' '$Login' '$Token' '$Key' '$group'"
    $cmd="tr -d '\r' | (if [ `$(id -u) -eq 0 ]; then exec bash -s -- $argsRemote; else exec sudo -n --preserve-env=SSH_CONNECTION bash -s -- $argsRemote; fi)"
    $r=Invoke-LoggedSsh $Connection $cmd $RemoteCode
    if (-not $DeferOutput) { foreach ($line in $r.Lines) { if ($line -notmatch '^LAM_') { Write-Host $line } } }
    return $r
}
function Inspect-Account($Connection,[string]$Login,[string]$Payload='', [switch]$SetupPersonal,$EmployeeKey) {
    $r=Invoke-Remote $Connection 'inspect' $Login '' $Payload -DeferOutput:$SetupPersonal
    if ($SetupPersonal) {
        # The first inspection also establishes SSH authentication. Offer setup before
        # handling the employee inspection result, even if the remote command failed.
        if ($r.Code -eq 0 -or $r.Auth -in @('publickey','password','keyboard-interactive')) {
            Write-Host '[OK] SSH connection established.'
            Offer-PersonalSetup $Connection $EmployeeKey $Login
        }
        foreach ($line in $r.Lines) { if ($line -notmatch '^LAM_') { Write-Host $line } }
    }
    if ($r.Code -ne 0) { throw "Remote inspection failed (exit $($r.Code))." }
    $state=''; $token=''; $origin=''; $same=$false; $health=$false; $fps=@()
    foreach ($line in $r.Lines) {
        if ($line -cmatch '^LAM_STATE=(new|active|revoked|quarantine|unmanaged)$') { $state=$Matches[1] }
        elseif ($line -cmatch '^LAM_TOKEN=([0-9a-f]{64})$') { $token=$Matches[1] }
        elseif ($line -cmatch '^LAM_ORIGIN=(local|external)$') { $origin=$Matches[1] }
        elseif ($line -ceq 'LAM_SAME=1') { $same=$true }
        elseif ($line -ceq 'LAM_HEALTH=1') { $health=$true }
        elseif ($line -cmatch '^LAM_FP=(SHA256:[A-Za-z0-9+/=]+)$') { $fps+=@($Matches[1]) }
    }
    if (-not $state -or -not $token) { throw 'Unexpected server response; no change attempted.' }
    return [pscustomobject]@{ State=$state; Token=$token; Origin=$origin; Same=$same; Healthy=$health; Fingerprints=($fps -join ', ') }
}
function Get-Record([string]$Login,[string]$Server) {
    if ($script:Registry.Users.ContainsKey($Login) -and $script:Registry.Users[$Login].Servers.ContainsKey($Server)) { return $script:Registry.Users[$Login].Servers[$Server] }
}
function Set-Record([string]$Login,[string]$Server,$Connection,[string]$State,[string]$Fingerprint,[string]$Detail,$Key=$null) {
    if (-not $script:Registry.Users.ContainsKey($Login)) { $script:Registry.Users[$Login]=@{ KeyFile=''; KeyFingerprint=''; Servers=@{} } }
    $person=$script:Registry.Users[$Login]
    if ($Key -and $State -eq 'Active') { $person.KeyFile=$Key.File; $person.KeyFingerprint=$Key.Fingerprint }
    $old=Get-Record $Login $Server
    $r=@{ State=$State; Fingerprint=$Fingerprint; LastAttempt=[DateTime]::UtcNow.ToString('o'); Detail=$Detail; HostName=''; Port=''; SshUser=''; LastGranted=''; LastRevoked='' }
    if ($old) {
        foreach ($f in @('HostName','Port','SshUser','LastGranted','LastRevoked')) { $r[$f]=[string]$old[$f] }
    }
    if ($Connection) { $r.HostName=$Connection.HostName; $r.Port=$Connection.Port; $r.SshUser=$Connection.User }
    if ($State -eq 'Active' -and (-not $old -or $old.State -ne 'Active' -or -not $r.LastGranted)) { $r.LastGranted=$r.LastAttempt }
    if ($State -eq 'Revoked' -and (-not $old -or $old.State -ne 'Revoked' -or -not $r.LastRevoked)) { $r.LastRevoked=$r.LastAttempt }
    $person.Servers[$Server]=$r
    Save-Registry
}
function Process-Server([string]$Action,[string]$Login,[string]$Server,$Key) {
    $old=Get-Record $Login $Server
    $conn=Connect-Profile $Server $old
    if (-not $conn) { return 'Skipped' }
    $payload=''; if ($Key) { $payload=$Key.Payload }
    $setupPersonal=$Action -in @('grant','update')
    try { $check=Inspect-Account $conn $Login $payload -SetupPersonal:$setupPersonal -EmployeeKey $Key }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch {
        $manual=Offer-ManualConnection $conn
        if (-not $manual) { throw }
        $conn=$manual
        $check=Inspect-Account $conn $Login $payload -SetupPersonal:$setupPersonal -EmployeeKey $Key
    }
    Write-Host "Account state: $($check.State)"
    if ($Action -eq 'check') {
        if ($check.State -eq 'active' -and $check.Healthy -and $check.Fingerprints) {
            if ($old -and $old.Fingerprint -and $old.Fingerprint -ne $check.Fingerprints) { Write-Warning 'Server key differs from registry.'; return 'Failed' }
            Write-Host '[OK] Managed policy and key present. This is not a real employee login test.'; return 'OK'
        }
        if ($check.State -eq 'revoked' -and $check.Healthy -and $old -and $old.State -eq 'Revoked') { Write-Host '[OK] Managed access is revoked.'; return 'OK' }
        if ($check.Origin -eq 'external') { Write-Warning 'Existing non-local account (NSS/directory service); not covered by the local-account policy. Registry not changed.' }
        else { Write-Warning 'Unexpected account or policy state. Registry not changed.' }
        return 'Failed'
    }
    if ($check.State -eq 'unmanaged') {
        if ($check.Origin -eq 'external') {
            Write-Warning 'Existing non-local account (NSS/directory service). Employee account unchanged. Manage its privileges through the appropriate directory policy; local account lifecycle operations are not supported.'
        } else {
            Write-Warning 'Existing unmanaged local account. Employee account unchanged.'
        }
        return 'Failed'
    }
    $op=$Action
    if ($Action -eq 'revoke') {
        if ($check.State -eq 'new') { Write-Warning 'Account absent. No revocation performed; review this server manually.'; return 'Failed' }
        # Revoked accounts may have incomplete cleanup; run idempotent revocation again.
    } elseif ($check.State -eq 'active') {
        if (-not $check.Healthy) { Write-Warning 'Managed policy is not healthy. No changes.'; return 'Failed' }
        if ($check.Same) {
            Set-Record $Login $Server $conn 'Active' $Key.Fingerprint 'Existing access verified' $Key
            Write-Host '[OK] Key matches; no changes.'; return 'OK'
        }
        Write-Host "New fingerprint: $($Key.Fingerprint)"
        Write-Warning 'The current authorized_keys file will be replaced.'
        if (-not (Confirm-Yes "Replace the key for $Login on ${Server}?")) { return 'Skipped' }
        $op='update'
    } elseif ($Action -eq 'update') {
        Write-Warning 'Key update requires an active managed account. Use grant/restore instead.'; return 'Failed'
    } elseif ($check.State -in @('revoked','quarantine')) {
        if (-not (Confirm-Yes "Restore access for $Login on ${Server}?")) { return 'Skipped' }
    }
    # Persist the intention before mutation, so an interruption cannot hide an uncertain server.
    $fp=$check.Fingerprints
    if ($op -ne 'revoke') { $fp=$Key.Fingerprint }
    Set-Record $Login $Server $conn 'Pending' $fp "$op started; verify if interrupted"
    $r=Invoke-Remote $conn $op $Login $check.Token $payload
    if ($r.Code -ne 0) {
        Set-Record $Login $Server $conn 'Pending' $fp "$op failed (exit $($r.Code)); manual verification needed"
        Write-Warning "Operation failed (exit $($r.Code)). Continuing with the next server."; return 'Failed'
    }
    # Confirm the resulting server state; SSH could be interrupted after applying a change.
    $after=Inspect-Account $conn $Login $payload
    if ($op -eq 'revoke') {
        if ($after.State -ne 'revoked' -or -not $after.Healthy) { throw 'Revocation could not be verified; entry remains pending.' }
        Set-Record $Login $Server $conn 'Revoked' '' 'Managed revocation verified'
    } else {
        if ($after.State -ne 'active' -or -not $after.Healthy -or -not $after.Same) { throw 'Grant/update could not be verified; entry remains pending.' }
        Set-Record $Login $Server $conn 'Active' $Key.Fingerprint "$op verified" $Key
    }
    return 'OK'
}
function Show-Registry {
    if (-not $script:Registry.Users.Count) { Write-Host 'Registry is empty.'; return }
    foreach ($name in @($script:Registry.Users.Keys | Sort-Object)) {
        Write-Host "`n$name"
        $person=$script:Registry.Users[$name]
        foreach ($server in @($person.Servers.Keys | Sort-Object)) {
            $r=$person.Servers[$server]
            Write-Host ('  {0,-22} {1,-9} {2}  {3}' -f $server,$r.State,$r.LastAttempt,$r.Fingerprint)
            if ($r.State -eq 'Pending') { Write-Host "    $($r.Detail)" }
        }
    }
}
# Prevent concurrent writers without leaving an extra persistent settings file.
$hashProvider=[Security.Cryptography.SHA256]::Create()
try { $lockHash=[BitConverter]::ToString($hashProvider.ComputeHash([Text.Encoding]::UTF8.GetBytes($RegistryPath.ToLowerInvariant()))).Replace('-','') } finally { $hashProvider.Dispose() }
$mutex=[Threading.Mutex]::new($false,"Local\LinuxAdminManage-$lockHash")
$locked=$false
try {
    try { $locked=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked=$true }
    if (-not $locked) { throw 'Another instance is using this registry.' }
    Write-Host '=== Linux administrator management v3.4.0 ==='
    Write-Host 'Ctrl+C - exit. Employee private keys are never requested or transferred.'
    Init-Registry
    while ($true) {
        Write-Host "`n1. Grant / restore access"
        Write-Host '2. Update SSH key'
        Write-Host '3. Revoke access'
        Write-Host '4. Show registry'
        Write-Host '5. Check access on servers (read-only)'
        Write-Host '6. Configure my SSH connection / public key'
        Write-Host '0. Exit | Ctrl+C - exit'
        $choice=Select-Number 'Select action' 6
        if ($choice -eq 6) { Configure-PersonalConnection; continue }
        if ($choice -eq 0) { return }
        if ($choice -eq 4) { Show-Registry; continue }
        $action=@{1='grant';2='update';3='revoke';5='check'}[$choice]
        $login=Choose-Login $action; if (-not $login) { continue }
        $key=$null
        if ($action -in @('grant','update')) { $key=Select-Key $login; if (-not $key) { continue } }
        $servers=@(Choose-Servers $login $action); if (-not $servers.Count) { continue }
        if ($action -eq 'revoke') {
            Write-Host "Revoke $login on: $($servers -join ', ')"
            Write-Host 'Managed SSH keys and sudo access will be removed; account and home will be retained. Active user sessions will be terminated where possible.'
            if (-not (Confirm-Yes 'Confirm revocation?')) { continue }
        }
        do {
            $failed=@(); $ok=0; $skipped=0; $i=0
            foreach ($server in $servers) {
                $i++; Write-Host "`n[$i/$($servers.Count)] $server"
                try {
                    $status=Process-Server $action $login $server $key
                    if ($status -eq 'OK') { $ok++ } elseif ($status -eq 'Skipped') { $skipped++ } else { $failed+=@($server) }
                } catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch [System.IO.IOException] { throw }
                catch {
                    Write-Warning $_.Exception.Message
                    $failed+=@($server)
                    # No mutation is made after an exception. Existing registry entries stay tracked.
                }
            }
            Write-Host "`nCompleted: $ok; failed: $($failed.Count); skipped: $skipped."
            if ($failed.Count) { Write-Host "Failed servers: $($failed -join ', ')" }
            if ($failed.Count -and (Confirm-Yes 'Retry failed servers only?')) { $servers=$failed } else { break }
        } while ($true)
    }
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
