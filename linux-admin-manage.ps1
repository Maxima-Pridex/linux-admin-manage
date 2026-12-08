# Linux administrator management v3.5.0-test.9 - Windows PowerShell 5.1 / PowerShell 7
$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$KeyDir = $PSScriptRoot
$RegistryPath = Join-Path $PSScriptRoot 'linux-admin-manage.psd1'
$LegacyRegistryPath = Join-Path $PSScriptRoot 'admin-manage.psd1'
$script:LastLogin = ''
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
# Inspect literal AllowUsers addresses without inheriting the operator's IP.
access_config() {
    local name=$1 source=${2:-} cfg=${3:-} addr=127.0.0.1 laddr=127.0.0.1 port=22 unused
    local -a args=()
    if [[ -n ${SSH_CONNECTION:-} ]]; then read -r addr unused laddr port <<< "$SSH_CONNECTION"; fi
    [[ -z $source ]] || addr=$source
    [[ -z $cfg ]] || args=(-f "$cfg")
    "$SSHD" -T "${args[@]}" -C "user=$name,host=$addr,addr=$addr,laddr=$laddr,lport=$port"
}
rules_from() { awk '$1=="allowusers" {for(i=2;i<=NF;i++) print $i}' | LC_ALL=C sort; }
main_rules() {
    awk 'tolower($1)=="match" {m=1} tolower($1)=="allowusers" {if(m) bad=1; else for(i=2;i<=NF;i++) print $i} END {if(bad) exit 1}' "$1" | LC_ALL=C sort
}
literal_rule() {
    local rule=$1
    [[ $rule =~ ^[A-Za-z_][A-Za-z0-9_.-]*(@[0-9A-Fa-f:.]+)?$ ]] || return 1
    if [[ $rule == *@* ]]; then
        command -v python3 >/dev/null || return 1
        python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "${rule#*@}" 2>/dev/null || return 1
    fi
    return 0
}
simple_allowlist() {
    local conf=$1 cfg=/etc/ssh/sshd_config direct effective rule
    [[ -f $cfg && ! -L $cfg && $(stat -c %u "$cfg") == 0 && $(stat -c %h "$cfg") == 1 ]] || return 1
    (( (8#$(stat -c %a "$cfg") & 0022) == 0 )) || return 1
    direct=$(main_rules "$cfg") || return 1
    effective=$(rules_from <<< "$conf")
    [[ -n $direct && $direct == "$effective" ]] || return 1
    while IFS= read -r rule; do literal_rule "$rule" || return 1; done <<< "$direct"
}
rule_matches() {
    local pattern=$1 name=$2 addr=$3 p h
    if [[ $pattern == *@* ]]; then
        p=${pattern%%@*}; h=${pattern#*@}
        [[ $p =~ ^[A-Za-z0-9_.?*-]+$ ]] || return 2
        [[ $name == $p ]] || return 1
        [[ $h =~ ^[0-9A-Fa-f:.]+$ ]] || return 2
        command -v python3 >/dev/null || return 2
        python3 -c 'import ipaddress,sys
try: sys.exit(0 if ipaddress.ip_address(sys.argv[1]) == ipaddress.ip_address(sys.argv[2]) else 1)
except ValueError: sys.exit(2)' "$h" "$addr" 2>/dev/null
    else
        [[ $pattern =~ ^[A-Za-z0-9_.?*-]+$ ]] || return 2
        [[ $name == $pattern ]]
    fi
}
# Simulate the active state, excluding only the managed quarantine group.
access_at() {
    local name=$1 source=$2 cfg=${3:-} conf rule kind group rc matched unknown present actual=127.0.0.1
    local -a groups=()
    if [[ -n ${SSH_CONNECTION:-} ]]; then read -r actual _ <<< "$SSH_CONNECTION"; fi
    [[ -z $source ]] || actual=$source
    conf=$(access_config "$name" "$source" "$cfg") || return 1
    read -r -a groups <<< "$(id -nG "$name")" || return 1
    for rule in 'authenticationmethods publickey' 'pubkeyauthentication yes' 'passwordauthentication no' 'usepam yes' 'authorizedkeyscommand none'; do
        grep -Fxq "$rule" <<< "$conf" || { echo "[WARNING] Expected SSH setting $rule for $name from $actual." >&2; return 1; }
    done
    grep -Eq '^(kbdinteractiveauthentication|challengeresponseauthentication) no$' <<< "$conf" || return 1
    grep -Eq '^authorizedkeysfile (\.ssh/authorized_keys|%h/\.ssh/authorized_keys)$' <<< "$conf" || return 1
    grep -E '^denygroups ' <<< "$conf" | grep -Eq "(^| )$REVOKED( |$)" || return 1
    for kind in denyusers denygroups allowusers allowgroups; do
        matched=0; unknown=0; present=0
        while IFS= read -r rule; do
            [[ -n $rule ]] || continue
            present=1
            if [[ $kind == *users ]]; then
                if rule_matches "$rule" "$name" "$actual"; then matched=1
                else rc=$?; if [[ $rc != 1 ]]; then unknown=1; fi; fi
            else
                for group in "${groups[@]}"; do
                    [[ $group != "$REVOKED" ]] || continue
                    if [[ ! $rule =~ ^[A-Za-z0-9_.?*-]+$ ]]; then unknown=1; continue; fi
                    if [[ $group == $rule ]]; then matched=1; fi
                done
            fi
        done < <(awk -v k="$kind" '$1==k {for(i=2;i<=NF;i++) print $i}' <<< "$conf")
        if [[ $kind == deny* ]]; then
            if (( matched )); then echo "[WARNING] SSH $kind blocks $name from $actual." >&2; return 1; fi
            if (( unknown )); then echo "[WARNING] Cannot verify complex SSH $kind rules for $name from $actual." >&2; return 1; fi
        elif (( present && !matched )); then
            if (( unknown )); then echo "[WARNING] Cannot verify complex SSH $kind rules for $name from $actual." >&2
            else echo "[WARNING] SSH $kind does not permit $name from $actual." >&2; fi
            return 1
        fi
    done
    return 0
}
access_ok() {
    local name=$1 conf source rule found=0 bad=0 rules
    conf=$(access_config "$name") || return 1
    rules=$(rules_from <<< "$conf")
    if [[ -z $rules ]]; then access_at "$name" ''; return; fi
    while IFS= read -r rule; do
        [[ ${rule%%@*} == "$name" ]] || continue
        found=1; source=''
        if [[ $rule == *@* ]]; then
            if ! literal_rule "$rule"; then echo "[WARNING] Cannot verify non-literal AllowUsers source: $rule" >&2; bad=1; continue; fi
            source=${rule#*@}
        fi
        if ! access_at "$name" "$source"; then bad=1; fi
    done <<< "$rules"
    if (( !found )); then access_at "$name" ''; return; fi
    (( !bad ))
}
apply_allowlist() {
    local name=$1 payload=$2 cfg=/etc/ssh/sshd_config conf rule old desired other expected candidate backup person source before after
    conf=$(access_config "$name") || fail 'Cannot inspect SSH access policy.'
    simple_allowlist "$conf" || fail 'AllowUsers is not a simple global list in sshd_config; manual review required.'
    old=$(main_rules "$cfg") || fail 'Cannot read global AllowUsers.'
    desired=$(printf '%s' "$payload" | base64 -d) || fail 'Invalid access payload.'
    [[ -n $desired ]] || fail 'At least one access rule is required. Use revoke to remove all access.'
    while IFS= read -r rule; do
        literal_rule "$rule" && [[ ${rule%%@*} == "$name" ]] || fail 'Invalid selected access rule.'
        if [[ $rule == "$name" ]]; then
            if grep -q '@' <<< "$old" && ! grep -Fxq "$name" <<< "$old"; then fail 'Cannot grant unrestricted access in an IP-restricted policy.'; fi
            [[ $desired == "$name" ]] || fail 'Do not combine unrestricted and IP-specific access.'
        fi
    done <<< "$desired"
    desired=$(sort -u <<< "$desired")
    other=$(awk -v u="$name" '{split($0,a,"@"); if(a[1]!=u) print}' <<< "$old")
    expected=$(printf '%s\n%s\n' "$other" "$desired" | sed '/^$/d' | sort)
    if [[ $old == "$expected" ]]; then echo '[OK] AllowUsers entries unchanged.'; return 0; fi
    "$SSHD" -t || fail 'Existing SSH configuration is invalid.'
    backup=$(mktemp /etc/ssh/sshd_config.admin-manage-backup.XXXXXXXX)
    cp -a -- "$cfg" "$backup" || fail 'Cannot back up SSH configuration.'
    candidate=$(mktemp /etc/ssh/.admin-manage-candidate.XXXXXXXX)
    cp -a -- "$backup" "$candidate" || { rm -f -- "$candidate"; fail 'Cannot stage SSH configuration.'; }
    if ! awk -v u="$name" -v selected="$desired" '
        tolower($1)=="match" {m=1}
        !m && tolower($1)=="allowusers" {
            if(!added) {n=split(selected,a,"\n"); for(i=1;i<=n;i++) print "AllowUsers " a[i]; added=1}
            changed=0; out=$1
            for(i=2;i<=NF;i++) {split($i,b,"@"); if(b[1]==u) changed=1; else out=out " " $i}
            if(!changed) print $0; else if(out!=$1) print out
            next
        }
        {print}
        END {if(!added) exit 1}' "$backup" > "$TMP/sshd-proposed" ||
       ! cat "$TMP/sshd-proposed" > "$candidate" ||
       ! "$SSHD" -t -f "$candidate"; then
        rm -f -- "$candidate"; fail 'Candidate validation failed; live configuration unchanged.'
    fi
    for person in root "$name"; do
        while IFS= read -r source; do
            if ! before=$(access_config "$person" "$source") ||
               ! after=$(access_config "$person" "$source" "$candidate") ||
               [[ $(rules_from <<< "$before") != "$old" ]] ||
               [[ $(rules_from <<< "$after") != "$expected" ]] ||
               ! diff -u <(sed '/^allowusers /d' <<< "$before") <(sed '/^allowusers /d' <<< "$after"); then
                rm -f -- "$candidate"; fail 'Effective configuration differs unexpectedly; live configuration unchanged.'
            fi
        done < <(printf '\n'; awk -F@ 'NF==2 {print $2}' <<< "$desired")
    done
    while IFS= read -r rule; do
        source=''; if [[ $rule == *@* ]]; then source=${rule#*@}; fi
        if ! access_at "$name" "$source" "$candidate"; then
            rm -f -- "$candidate"; fail "Selected access $rule is blocked by another SSH restriction."
        fi
    done <<< "$desired"
    if ! cmp -s "$cfg" "$backup"; then rm -f -- "$candidate"; fail 'SSH configuration changed during validation; retry.'; fi
    init_log
    log "ALLOW_EDIT_START user=$name backup=$backup"
    mv -Tf -- "$candidate" "$cfg" || fail 'Cannot install validated SSH configuration.'
    if ! "$SSHD" -t || ! reload_ssh; then
        candidate=$(mktemp /etc/ssh/.admin-manage-rollback.XXXXXXXX)
        cp -a -- "$backup" "$candidate" && mv -Tf -- "$candidate" "$cfg" || fail "Rollback failed; restore $backup manually."
        "$SSHD" -t && reload_ssh || fail "SSH reload failed after rollback; backup: $backup"
        fail 'SSH reload failed; original configuration restored.'
    fi
    log "ALLOW_EDIT_OK user=$name backup=$backup"
    echo "[OK] AllowUsers updated only for $name. Backup: $backup"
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
state_token() { { printf '%s\n' "$1"; sha256sum < "$TMP/current"; sha256sum < /etc/ssh/sshd_config; access_config "$u" | sha256sum; } | sha256sum | awk '{print $1}'; }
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
op=${1:-}; u=${2:-}; expected=${3:-}; payload=${4:-}; access_payload=${6:-}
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
    if [[ $state != unmanaged ]]; then
        conf=$(access_config "$u") || fail 'Cannot inspect effective SSH configuration.'
        rules=$(rules_from <<< "$conf")
        printf 'LAM_SSH_POLICY=1\n'
        while IFS= read -r line; do
            printf 'LAM_SSH_RULE=%s\n' "$line"
        done < <(awk '$1=="denyusers" || $1=="allowgroups" || $1=="denygroups" {print}' <<< "$conf")
        if [[ -n $rules ]]; then
            while IFS= read -r rule; do printf 'LAM_ALLOW=%s\n' "$rule"; done <<< "$rules"
            if simple_allowlist "$conf"; then echo 'LAM_ALLOW_EDIT=1'; fi
        fi
    fi
    if [[ $state == active || $state == revoked ]]; then
        healthy=1
        if ! (policy_exists); then
            echo '[WARNING] Managed SSH or sudo configuration is missing, unsafe or differs from the expected policy.'
            healthy=0
        fi
        shadow_record=$(getent shadow "$u") || shadow_record=''
        if [[ -z $shadow_record ]]; then
            echo '[WARNING] Cannot read local password/account expiration state.'
            healthy=0
        fi
        password_field=$(cut -d: -f2 <<< "$shadow_record")
        expiration_field=$(cut -d: -f8 <<< "$shadow_record")
        if [[ $state == active ]]; then
            if access_ok "$u"; then echo 'LAM_ACCESS_OK=1'
            else
                echo '[WARNING] SSH access restrictions or source-specific key-only policy could not be verified.'
                healthy=0
            fi
            if ! verify_ssh "$u"; then
                echo '[WARNING] Managed key-only SSH settings do not match the expected policy at the administrative connection source.'
                healthy=0
            fi
            if ! verify_sudo "$u"; then
                echo '[WARNING] Expected NOPASSWD: ALL sudo privileges are not effective.'
                healthy=0
            fi
            if [[ -n $shadow_record ]]; then
                case $password_field in
                    '') echo '[WARNING] Local password field is empty; this is not permitted.'; healthy=0;;
                    '!'*|'*'*) :;;
                    *) echo '[WARNING] Local password is set. SSH key-only policy is checked separately; the local password is not changed.';;
                esac
            fi
            if [[ -n $shadow_record && -n $expiration_field ]]; then
                echo '[WARNING] Account has an expiration date; expected no expiration.'
                healthy=0
            fi
        else
            if ! verify_deny "$u"; then echo '[WARNING] Managed DenyGroups restriction is not effective.'; healthy=0; fi
            if [[ $expiration_field != 0 ]]; then echo '[WARNING] Revoked account is not expired as expected.'; healthy=0; fi
            if [[ -s $TMP/current ]]; then echo '[WARNING] Revoked account still has authorized SSH keys.'; healthy=0; fi
            if sudo -n -l -U "$u" >/dev/null 2>&1; then echo '[WARNING] Revoked account still has sudo privileges.'; healthy=0; fi
            if pgrep -u "$(id -u "$u")" >/dev/null 2>&1; then echo '[WARNING] Revoked account still has running processes.'; healthy=0; fi
        fi
        printf 'LAM_HEALTH=%s\n' "$healthy"
    elif [[ $state == quarantine ]]; then
        echo '[WARNING] Account is in both managed groups; access remains quarantined.'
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
    access)
        [[ $state == active ]] || fail 'Only active managed accounts can edit access independently.'
        policy_exists && verify_ssh "$u" && verify_sudo "$u" || fail 'Managed policy not effective; manual review required.'
        [[ -s $TMP/current ]] || fail 'No installed SSH key.'
        shadow_record=$(getent shadow "$u") || fail 'Cannot read managed account state.'
        [[ -n $(cut -d: -f2 <<< "$shadow_record") && -z $(cut -d: -f8 <<< "$shadow_record") ]] || fail 'Managed account has an empty password field or an expiration date.'

        apply_allowlist "$u" "$payload"
        ;;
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
        if [[ -n $access_payload ]]; then apply_allowlist "$u" "$access_payload"; fi
        access_ok "$u" || fail 'SSH access cannot be verified; account remains quarantined. Review access restrictions.'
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
    if (Test-Path -LiteralPath $LegacyRegistryPath) {
        if (Test-Path -LiteralPath $RegistryPath) {
            throw 'Both old and new registry files exist. Back up both and resolve which is current before starting; no registry changed.'
        }
        $legacy = Import-PowerShellDataFile -LiteralPath $LegacyRegistryPath
        if ($legacy.Schema -notin @('1','2') -or $legacy.Users -isnot [System.Collections.IDictionary]) { throw 'Invalid legacy registry; no registry changed.' }
        if ($legacy.Group -and -not (Valid-Group $legacy.Group)) { throw 'Invalid Group in legacy registry; no registry changed.' }
        $backup = $LegacyRegistryPath + '.rename.' + [guid]::NewGuid().ToString('N') + '.bak'
        [IO.File]::Copy($LegacyRegistryPath,$backup,$false)
        [IO.File]::Move($LegacyRegistryPath,$RegistryPath)
        Write-Host "Registry renamed to linux-admin-manage.psd1. Backup: $backup"
        Write-Warning 'Use only linux-admin-manage.ps1 from now on; remove or archive the old script.'
    }
    if (Test-Path -LiteralPath $RegistryPath) {
        $script:Registry = Import-PowerShellDataFile -LiteralPath $RegistryPath
        if ($script:Registry.Schema -notin @('1','2') -or $script:Registry.Users -isnot [System.Collections.IDictionary]) { throw 'Unsupported or invalid linux-admin-manage.psd1. Restore the original file.' }
        if ($script:Registry.Group -and -not (Valid-Group $script:Registry.Group)) { throw 'Invalid Group in linux-admin-manage.psd1. Correct or remove the Group field.' }
        if ($script:Registry.Schema -eq '1') { Upgrade-Registry }
    } else {
        $script:Registry = @{ Schema='2'; Group=''; Users=@{} }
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
    Write-Host 'The group is saved in linux-admin-manage.psd1. To change it, edit Group or move/delete the file to be prompted again.'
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
# Store only normalized OpenSSH public material; fingerprints are verified by OpenSSH.
function Convert-EmployeePublicKey([string]$Text) {
    $lines=@($Text -split '\r?\n' | Where-Object { $_.Trim() })
    if ($lines.Count -ne 1 -or $lines[0] -cnotmatch '^\s*(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/]+={0,2})(?:\s+.*)?$') {
        Write-Warning 'Expected exactly one OpenSSH public key without options.'; return
    }
    $material=$Matches[1]+' '+$Matches[2]
    $tmp=[IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllText($tmp,($material+[char]10),[Text.Encoding]::ASCII)
        $finger=@(& ssh-keygen.exe -lf $tmp 2>$null)
        if ($LASTEXITCODE -ne 0 -or $finger.Count -ne 1 -or $finger[0] -notmatch '^\d+\s+(SHA256:[A-Za-z0-9+/=]+)\s') {
            Write-Warning 'Invalid public key.'; return
        }
        $fp=$Matches[1]
        return [pscustomobject]@{ PublicKey=$material; Fingerprint=$fp; Description=$finger[0]; Payload=[Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($material+[char]10)) }
    } catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { Write-Warning 'Could not validate public key.'; return }
    finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}
function Read-EmployeeKeyFile([string]$Path) {
    if (-not $Path -or $Path -notmatch '\.pub$' -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Write-Warning 'Select an existing .pub file.'; return
    }
    try { $contents=Get-Content -LiteralPath $Path -Raw -ErrorAction Stop }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { Write-Warning 'Could not read the public key file.'; return }
    return (Convert-EmployeePublicKey $contents)
}
function Upgrade-Registry {
    # Never infer a key from a filename alone. Preserve the old fingerprint and
    # every server record if the original file is missing, invalid or changed.
    $backup=$RegistryPath+'.schema1.'+[guid]::NewGuid().ToString('N')+'.bak'
    Copy-Item -LiteralPath $RegistryPath -Destination $backup -ErrorAction Stop
    foreach ($name in @($script:Registry.Users.Keys)) {
        $person=$script:Registry.Users[$name]
        $person.PublicKey=''
        $key=$null
        if ($person.KeyFile -and $person.KeyFingerprint -and [IO.Path]::GetFileName($person.KeyFile) -eq $person.KeyFile) {
            $key=Read-EmployeeKeyFile (Join-Path $KeyDir $person.KeyFile)
        }
        if ($key -and $key.Fingerprint -ceq $person.KeyFingerprint) {
            $person.PublicKey=$key.PublicKey
            Write-Host "[OK] Imported public key for $name."
        } elseif ($person.KeyFingerprint -or $person.KeyFile) {
            Write-Warning "Public key for $name was not imported. Re-import the correct .pub file when needed. Server records retained."
        }
        $person.Remove('KeyFile')
    }
    $script:Registry.Schema='2'
    Save-Registry
    Write-Host "Registry upgraded to schema 2. Original backup: $backup"
}
function Select-Key([string]$Login,[string]$Action) {
    $person=$null
    if ($script:Registry.Users.ContainsKey($Login)) { $person=$script:Registry.Users[$Login] }
    $registered=$null
    if ($person -and $person.PublicKey) {
        $registered=Convert-EmployeePublicKey $person.PublicKey
        if (-not $registered -or $registered.Fingerprint -cne $person.KeyFingerprint) {
            Write-Warning 'Registered public key does not match its saved fingerprint. Import a verified .pub file.'
            $registered=$null
        }
    }

    # Grant/restore never asks to replace an already registered, validated key.
    if ($Action -eq 'grant' -and $registered) {
        Write-Host "Using registered public key for ${Login}: $($registered.Description)"
        return $registered
    }
    # A missing key can be recovered from another registry entry only when
    # the fingerprint is already known for the target login.
    $recovered=$null; $recoveredFrom=''
    if ($Action -eq 'grant' -and -not $registered -and $person) {
        $known=@()
        if ($person.KeyFingerprint) { $known+=@($person.KeyFingerprint) }
        elseif ($person.Servers) {
            $known=@($person.Servers.Values | Where-Object { $_.Fingerprint -and $_.State -ne 'Revoked' } | ForEach-Object { $_.Fingerprint } | Sort-Object -Unique)
        }
        if ($known.Count -eq 1) {
            foreach ($name in @($script:Registry.Users.Keys | Sort-Object)) {
                if ($name -eq $Login) { continue }
                $other=$script:Registry.Users[$name]
                if ($other.PublicKey -and $other.KeyFingerprint -ceq $known[0]) {
                    $candidate=Convert-EmployeePublicKey $other.PublicKey
                    if ($candidate -and $candidate.Fingerprint -ceq $known[0]) {
                        $recovered=$candidate; $recoveredFrom=$name; break
                    }
                }
            }
        }
    }
    while ($true) {
        $keys=@(Get-ChildItem -LiteralPath $KeyDir -Filter '*.pub' -File | Sort-Object Name)
        $default=-1; $offset=0
        Write-Host "Public SSH key for $Login"
        if ($registered) {
            Write-Host "1. Use registered key ($($registered.Description))"
            $offset=1
        } elseif ($recovered) {
            Write-Host "1. Recover matching key from $recoveredFrom ($($recovered.Description))"
            $offset=1; $default=1
        }
        for ($i=0; $i -lt $keys.Count; $i++) {
            $n=$i+1+$offset
            Write-Host ("{0}. {1}" -f $n,$keys[$i].Name)
            if ($Action -eq 'grant' -and -not $registered -and $keys[$i].Name -eq ($Login+'.pub')) { $default=$n }
        }
        if ($Action -eq 'grant' -and $default -lt 0 -and $keys.Count -eq 1 -and $offset -eq 0) { $default=1 }
        $pathChoice=$keys.Count+$offset+1
        Write-Host "$pathChoice. Use a public key from another .pub file"
        Write-Host '0. Back'
        $choice=Select-Number 'Select the employee PUBLIC key' $pathChoice $default
        if ($choice -eq 0) { return }
        if ($registered -and $choice -eq 1) {
            $key=$registered
        } elseif ($recovered -and $choice -eq 1) {
            $key=$recovered
        } elseif ($choice -eq $pathChoice) {
            $file=(Read-Host 'Path to employee .pub file (0 - back)').Trim().Trim('"')
            if ($file -eq '0') { continue }
            $key=Read-EmployeeKeyFile $file
        } else {
            $key=Read-EmployeeKeyFile $keys[$choice-$offset-1].FullName
        }
        if (-not $key) { continue }
        Write-Host "Selected public key: $($key.Description)"
        if ($person -and $person.KeyFingerprint -and $person.KeyFingerprint -cne $key.Fingerprint) {
            Write-Warning "This differs from the registered fingerprint: $($person.KeyFingerprint)"
            if ($Action -eq 'grant') { Write-Warning 'Use Update SSH key to change a known fingerprint.'; continue }
            if (-not (Confirm-Yes "Use this new public key for $Login?")) { continue }
        }
        return $key
    }
}
function Save-SelectedEmployeeKey([string]$Login,$Key) {
    if (-not $script:Registry.Users.ContainsKey($Login)) {
        $script:Registry.Users[$Login]=@{ PublicKey=''; KeyFingerprint=''; Servers=@{} }
    }
    $person=$script:Registry.Users[$Login]
    if ($person.PublicKey -cne $Key.PublicKey -or $person.KeyFingerprint -cne $Key.Fingerprint) {
        $person.PublicKey=$Key.PublicKey
        $person.KeyFingerprint=$Key.Fingerprint
        Save-Registry
        Write-Host "[OK] Public key for $Login saved in the registry."
    }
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
    return [pscustomobject]@{ Target=$target; Options=$opts; HostName=$hostName; User=$user; Port=[string]$port; Known=$profile.Known; Identity=$identity; Server=$Server; Auth='unknown'; LastFailure=''; Session=$null; SessionDebug='' }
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
# Start-Process takes a Windows command-line string rather than an argv array.
function ConvertTo-WindowsArgument([string]$Argument) {
    return ('"' + ($Argument -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"')
}
# A sudo password prompt has no newline. Read chunks, not lines, so the
# prompt is visible immediately while SSH retains the real console input.
function Invoke-InteractiveSsh([string]$CommandLine) {
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName=(Get-Command ssh.exe -CommandType Application | Select-Object -First 1).Source
    $info.Arguments=$CommandLine
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$false
    $info.RedirectStandardInput=$false
    $info.RedirectStandardError=$false
    $info.RedirectStandardOutput=$true
    $info.StandardOutputEncoding=[Text.Encoding]::UTF8
    $process=[Diagnostics.Process]::new()
    $process.StartInfo=$info
    $started=$false
    $capture=[Text.StringBuilder]::new()
    $buffer=New-Object char[] 4096
    $pending=''; $shown=0
    try {
        $started=$process.Start()
        if (-not $started) { throw 'Could not start SSH.' }
        while ($true) {
            $read=$process.StandardOutput.ReadAsync($buffer,0,$buffer.Length)
            while (-not $read.IsCompleted) { Start-Sleep -Milliseconds 50 }
            $count=$read.GetAwaiter().GetResult()
            if ($count -eq 0) { break }
            $chunk=[string]::new($buffer,0,$count)
            [void]$capture.Append($chunk)
            # Stream human-readable output, but retain LAM_ protocol lines only
            # in the captured response. Do not buffer a partial password prompt.
            foreach ($part in ($chunk -split '(?<=\n)')) {
                if (-not $part) { continue }
                $pending+=$part
                $complete=$pending.EndsWith("`n")
                $prefix=$pending.TrimStart([char]13)
                $protocol=$prefix.StartsWith('LAM_',[StringComparison]::Ordinal)
                $possible=$prefix.Length -lt 4 -and 'LAM_'.StartsWith($prefix,[StringComparison]::Ordinal)
                if (-not $protocol -and (-not $possible -or $complete)) {
                    [Console]::Write($pending.Substring($shown))
                    $shown=$pending.Length
                }
                if ($complete) { $pending=''; $shown=0 }
            }
        }
        while (-not $process.WaitForExit(100)) { Start-Sleep -Milliseconds 50 }
        $code=$process.ExitCode
        # A remote PTY can add CR and ANSI CSI sequences to the output.
        $clean=($capture.ToString() -replace '\x1b\[[0-?]*[ -/]*[@-~]','').Replace("`r",'')
        return [pscustomobject]@{ Code=$code; Lines=@($clean -split "`n") }
    } finally {
        if ($started -and -not $process.HasExited) {
            try { $process.Kill(); $process.WaitForExit() } catch { }
        }
        $process.Dispose()
    }
}
function Invoke-LoggedSsh($Connection,[string]$Command,[string]$InputCode='', [switch]$Interactive) {
    $debugFile=[IO.Path]::GetTempFileName()
    $outputFile=$null
    try {
        $opts=$Connection.Options; $target=$Connection.Target
        # Disable connection reuse so the debug log reflects actual authentication.
        $logOpts=@('-o','ControlMaster=no','-o','ControlPath=none','-v','-E',$debugFile)
        if ($InputCode) {
            # Keep local stdin available for interactive OpenSSH prompts.
            $payload=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($InputCode))
            $Command="printf '%s' '$payload' | base64 -d | ($Command)"
        }
        $tty='-T'; if ($Interactive) { $tty='-tt' }
        $sshArgs=@($logOpts)+@($opts)+@($tty,$target,$Command)
        $commandLine=($sshArgs | ForEach-Object { ConvertTo-WindowsArgument $_ }) -join ' '
        if ($commandLine.Length -gt 30000) { throw 'SSH command exceeds the safe Windows command-line length. No remote command was started.' }
        if ($Interactive) {
            $result=Invoke-InteractiveSsh $commandLine
            $code=$result.Code; Check-Interrupted $code
            $lines=@($result.Lines)
        } else {
            $outputFile=[IO.Path]::GetTempFileName()
            # Capture only remote stdout; leave stdin and stderr on the console.
            $process=Start-Process -FilePath 'ssh.exe' -ArgumentList $commandLine -NoNewWindow -Wait -PassThru -RedirectStandardOutput $outputFile -ErrorAction Stop
            $code=$process.ExitCode; Check-Interrupted $code
            $lines=@([IO.File]::ReadAllLines($outputFile,[Text.Encoding]::UTF8))
        }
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
        return [pscustomobject]@{ Code=$code; Lines=$lines; Auth=$auth; Failure=$failure; LiveOutput=[bool]$Interactive }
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
    if (-not $Connection.Session -or -not $Connection.Session.Ready) { throw 'No authenticated SSH session for personal key setup.' }
    if ($key.Payload -cnotmatch '^[A-Za-z0-9+/]+={0,2}$') { throw 'Invalid personal key payload.' }
    # The worker runs the key installer as the original authenticated user.
    # Do not start a password-authenticated SSH connection just to append a key.
    Write-SessionLine $Connection.Session "ownkey $($key.Payload)"
    $r=Read-SessionResponse $Connection.Session 'DONE'
    foreach ($line in $r.Lines) { Write-Host $line }
    if ($r.Code -ne 0) { Write-Warning "Personal key operation failed (exit $($r.Code))."; return }
    # Test the selected fingerprint, rather than merely testing that some key works.
    $debugFile=[IO.Path]::GetTempFileName()
    try {
        $testOpts=@('-o','BatchMode=yes','-o','PreferredAuthentications=publickey','-o','ControlMaster=no','-o','ControlPath=none')
        if ($key.PrivatePath) { $testOpts+=@('-i',$key.PrivatePath) }
        $who=@(& ssh.exe @testOpts @opts -n -T -v -E $debugFile $target 'id -un')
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
function Test-PersonalPublicKeyLogin($Connection) {
    $debugFile=[IO.Path]::GetTempFileName()
    try {
        $opts=@('-o','BatchMode=yes','-o','PreferredAuthentications=publickey','-o','ControlMaster=no','-o','ControlPath=none')
        $connectionOpts=$Connection.Options; $target=$Connection.Target
        $who=@(& ssh.exe @opts @connectionOpts -n -T -v -E $debugFile $target 'id -un')
        $code=$LASTEXITCODE; Check-Interrupted $code
        if ($code -ne 0 -or -not @($who | Where-Object { $_ -ceq $Connection.User }).Count) { return $false }
        $debug=[IO.File]::ReadAllText($debugFile)
        return ($debug -match '(?m)(Authenticated to .* using "publickey"|Authentication succeeded \(publickey\))')
    } finally { Remove-Item -LiteralPath $debugFile -Force -ErrorAction SilentlyContinue }
}
function Offer-PersonalSetup($Connection,$EmployeeKey,[string]$EmployeeLogin='', [switch]$Explicit) {
    if ($EmployeeLogin -and $Connection.User -eq $EmployeeLogin) { Write-Warning 'Personal key setup skipped for the employee account.'; return }
    if ($script:Registry.Users.ContainsKey($Connection.User)) { Write-Warning 'Personal key setup skipped for a registered managed employee account.'; return }
    try {
        if ($Connection.Auth -ne 'publickey' -and (Test-PersonalPublicKeyLogin $Connection)) { $Connection.Auth='publickey' }
    } catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { Write-Warning 'Could not verify passwordless SSH login.' }
    $needKey=$Connection.Auth -ne 'publickey'
    $needProfile=-not $Connection.Known
    if (-not $needKey) { Write-Host '[OK] SSH public-key authentication already works.' }
    elseif ($Connection.Auth -in @('password','keyboard-interactive')) { Write-Host 'SSH used password or interactive authentication.' }
    else { Write-Host 'Passwordless SSH public-key login could not be verified.' }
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
    $conn=$null
    try {
        $conn=Connect-Profile $server $null
        if (-not $conn) { return }
        try { Open-RemoteSession $conn -PersonalOnly }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            $manual=Offer-ManualConnection $conn
            if (-not $manual) { throw }
            $conn=$manual
            Open-RemoteSession $conn -PersonalOnly
        }
        Offer-PersonalSetup $conn $null -Explicit
    } catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { Write-Warning $_.Exception.Message }
    finally { Close-RemoteSession $conn }
}

# An authenticated worker is scoped to one server operation. No remote agent,
# persistent root shell, password file, or sudoers changes are needed.
$SessionWorker = @'
set -u
umask 077
export LC_ALL=C
marker=$1
ssh_user=$2
mode=$3
[[ $ssh_user =~ ^[A-Za-z_][A-Za-z0-9_.-]*$ ]] || exit 1
case $mode in
    admin) [[ $EUID == 0 ]] || exit 1 ;;
    personal) [[ $(id -un) == "$ssh_user" ]] || exit 1 ;;
    *) exit 1 ;;
esac
printf '%s READY\n' "$marker"
IFS= read -r code || exit 0
IFS= read -r own_code || exit 0
[[ $code =~ ^[A-Za-z0-9+/]+={0,2}$ && $own_code =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || exit 1
while IFS= read -r request; do
    [[ $request != QUIT ]] || exit 0
    if [[ $request == ownkey\ * ]]; then
        read -r action key extra <<< "$request"
        [[ -z $extra && $key =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || exit 1
        # The installer must run with the authenticated SSH user's UID, never
        # with elevated privileges on a non-root user's home directory.
        script=$(printf '%s' "$own_code" | base64 -d) || exit 1
        if [[ $(id -un) == "$ssh_user" ]]; then
            bash -c "$script" -- "$key" </dev/null
        elif [[ $EUID == 0 ]]; then
            runuser -u "$ssh_user" -- /bin/bash -c "$script" -- "$key" </dev/null
        else
            exit 1
        fi
        status=$?
    else
        [[ $mode == admin && $EUID == 0 ]] || exit 1
        read -r action login token key group access extra <<< "$request"
        [[ -z $extra && -n $group && -n $key && -n $token && -n $login && $access =~ ^(-|[A-Za-z0-9+/]+={0,2})$ ]] || exit 1
        case $action in inspect|grant|update|revoke|access) ;; *) exit 1;; esac
        [[ $token != - ]] || token=''
        [[ $key != - ]] || key=''
        [[ $access != - ]] || access=''
        printf '%s' "$code" | base64 -d | bash -s -- "$action" "$login" "$token" "$key" "$group" "$access"
        status=$?
    fi
    printf '\n%s DONE %s\n' "$marker" "$status"
done
'@
$SessionWorker=$SessionWorker.Replace("`r",'')
function Write-SessionLine($Session,[string]$Line) {
    $bytes=[Text.Encoding]::UTF8.GetBytes($Line+"`n")
    try {
        $stream=$Session.Process.StandardInput.BaseStream
        $stream.Write($bytes,0,$bytes.Length); $stream.Flush()
    } finally { [Array]::Clear($bytes,0,$bytes.Length) }
}
function Send-SessionPassword($Session) {
    # sudo -S reads its password from the encrypted SSH channel. Never put it
    # in an argument, environment variable, transcript, or registry entry.
    $secret=Read-Host "[sudo] password for $($Session.User)" -AsSecureString
    $ptr=[IntPtr]::Zero; $chars=$null; $bytes=$null
    try {
        $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
        $chars=New-Object char[] ($secret.Length+1)
        for ($i=0; $i -lt $secret.Length; $i++) {
            $chars[$i]=[char]([int][Runtime.InteropServices.Marshal]::ReadInt16($ptr,2*$i) -band 0xffff)
        }
        $chars[$secret.Length]=[char]10
        $bytes=[Text.Encoding]::UTF8.GetBytes($chars)
        $stream=$Session.Process.StandardInput.BaseStream
        $stream.Write($bytes,0,$bytes.Length); $stream.Flush()
    } finally {
        if ($bytes) { [Array]::Clear($bytes,0,$bytes.Length) }
        if ($chars) { [Array]::Clear($chars,0,$chars.Length) }
        if ($ptr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
        if ($secret) { $secret.Dispose() }
    }
}
function Read-SessionResponse($Session,[ValidateSet('READY','DONE')][string]$Expected) {
    $lines=[Collections.Generic.List[string]]::new()
    $prompt=$Session.Marker+' PASSWORD '
    $buffer=New-Object char[] 4096
    while ($true) {
        # The sudo prompt need not end in a newline. Process it before
        # waiting for further output, and only during session startup.
        $index=$Session.Pending.IndexOf($prompt,[StringComparison]::Ordinal)
        $newline=$Session.Pending.IndexOf("`n",[StringComparison]::Ordinal)
        if ($Expected -eq 'READY' -and $index -ge 0 -and ($newline -lt 0 -or $index -lt $newline)) {
            $prefix=$Session.Pending.Substring(0,$index)
            if ($prefix.Trim()) { Write-Host $prefix }
            $Session.Pending=$Session.Pending.Substring($index+$prompt.Length)
            Send-SessionPassword $Session
            continue
        }
        if ($newline -ge 0) {
            $line=$Session.Pending.Substring(0,$newline).TrimEnd([char]13)
            $Session.Pending=$Session.Pending.Substring($newline+1)
            if ($Expected -eq 'READY' -and $line -ceq ($Session.Marker+' READY')) {
                return [pscustomobject]@{ Code=0; Lines=$lines.ToArray() }
            }
            if ($Expected -eq 'DONE' -and $line -cmatch ('^'+[regex]::Escape($Session.Marker)+' DONE ([0-9]{1,3})$')) {
                $code=[int]$Matches[1]; Check-Interrupted $code
                return [pscustomobject]@{ Code=$code; Lines=$lines.ToArray() }
            }
            if ($line) {
                $lines.Add($line)
                if ($Expected -eq 'READY') { Write-Host $line }
            }
            continue
        }
        $task=$Session.Process.StandardOutput.ReadAsync($buffer,0,$buffer.Length)
        while (-not $task.IsCompleted) { Start-Sleep -Milliseconds 50 }
        $count=$task.GetAwaiter().GetResult()
        if ($count -eq 0) {
            if ($Session.Pending.Trim()) { Write-Host $Session.Pending }
            while (-not $Session.Process.WaitForExit(100)) { Start-Sleep -Milliseconds 50 }
            $code=$Session.Process.ExitCode; Check-Interrupted $code
            throw "SSH privileged session ended before $Expected (exit $code). No automatic retry of a change."
        }
        $Session.Pending+=[string]::new($buffer,0,$count)
    }
}
function Close-RemoteSession($Connection) {
    if (-not $Connection -or -not $Connection.Session) { return }
    $s=$Connection.Session; $Connection.Session=$null
    try {
        if (-not $s.Process.HasExited) {
            try {
                if ($s.Ready) { Write-SessionLine $s 'QUIT' }
                $s.Process.StandardInput.Close()
            } catch { }
            if (-not $s.Process.WaitForExit(2000)) { $s.Process.Kill(); [void]$s.Process.WaitForExit(2000) }
        }
    } catch { }
    finally {
        # OpenSSH for Windows may hold its debug log exclusively while alive.
        # Collect authentication diagnostics only after the process has exited.
        try {
            if ($s.Process.HasExited) {
                $Connection.SessionDebug=[IO.File]::ReadAllText($s.DebugFile)
                if ($Connection.Auth -ne 'publickey' -and $Connection.SessionDebug -match '(?m)(?:Authenticated to .* using "([^"\r\n]+)"|Authentication succeeded \(([^)]+)\))') {
                    if ($Matches[1]) { $Connection.Auth=$Matches[1] } else { $Connection.Auth=$Matches[2] }
                }
            }
        } catch {
            # Diagnostics must never turn a completed account operation into a failure.
            Write-Verbose 'SSH diagnostics unavailable after session closure.'
        } finally {
            $s.Process.Dispose()
            Remove-Item -LiteralPath $s.DebugFile -Force -ErrorAction SilentlyContinue
        }
    }
}
function Open-RemoteSession($Connection,[switch]$PersonalOnly) {
    if ($Connection.Session) { return }
    if ($Connection.User -cnotmatch '^[A-Za-z_][A-Za-z0-9_.-]*$') { throw 'Unsupported SSH login.' }
    $Connection.SessionDebug=''
    $Connection.Auth='unknown'
    $debugFile=[IO.Path]::GetTempFileName()
    $marker='LAMSESSION_'+[guid]::NewGuid().ToString('N')
    $worker=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($SessionWorker))
    # No PTY for the line protocol: no terminal echo or line length limit.
    # SSH handles its own login prompts; sudo uses a separate masked prompt.
    $mode='admin'; if ($PersonalOnly) { $mode='personal' }
    $remote='exec 2>&1; actual=$(id -un) || exit 1; [ "$actual" = ''{2}'' ] || exit 1; worker=$(printf ''%s'' ''{0}'' | base64 -d) || exit 1; if [ ''{3}'' = personal ] || [ "$(id -u)" -eq 0 ]; then exec bash -c "$worker" -- ''{1}'' "$actual" ''{3}''; else exec sudo -S -p ''{1} PASSWORD '' --preserve-env=SSH_CONNECTION bash -c "$worker" -- ''{1}'' "$actual" ''{3}''; fi' -f $worker,$marker,$Connection.User,$mode
    $argsSsh=@('-o','ControlMaster=no','-o','ControlPath=none','-v','-E',$debugFile)+@($Connection.Options)+@('-T',$Connection.Target,$remote)
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName=(Get-Command ssh.exe -CommandType Application | Select-Object -First 1).Source
    $info.Arguments=($argsSsh | ForEach-Object { ConvertTo-WindowsArgument $_ }) -join ' '
    $info.UseShellExecute=$false; $info.CreateNoWindow=$false
    $info.RedirectStandardInput=$true; $info.RedirectStandardOutput=$true; $info.RedirectStandardError=$false
    $info.StandardOutputEncoding=[Text.Encoding]::UTF8
    $process=[Diagnostics.Process]::new(); $process.StartInfo=$info
    $started=$false
    try {
        $started=$process.Start()
        if (-not $started) { throw 'Could not start SSH.' }
        $Connection.Session=[pscustomobject]@{ Process=$process; Marker=$marker; Pending=''; DebugFile=$debugFile; User=$Connection.User; Ready=$false }
        $null=Read-SessionResponse $Connection.Session 'READY'
        $Connection.Session.Ready=$true
        $Connection.LastFailure=''
        Write-SessionLine $Connection.Session ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($RemoteCode)))
        Write-SessionLine $Connection.Session ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($OwnKeyCode)))
        if ($PersonalOnly) { Write-Host '[OK] SSH session established.' }
        else { Write-Host '[OK] Privileged SSH session established.' }
    } catch {
        if ($Connection.Session) { Close-RemoteSession $Connection }
        else { $process.Dispose(); Remove-Item -LiteralPath $debugFile -Force -ErrorAction SilentlyContinue }
        $debug=$Connection.SessionDebug
        if ($debug -match 'REMOTE HOST IDENTIFICATION HAS CHANGED|Offending .* key|Host key for .* has changed') { $Connection.LastFailure='HostKeyChanged'; Write-Warning 'Host key changed. Verify the fingerprint independently.' }
        elseif ($debug -match 'Host key verification failed') { $Connection.LastFailure='HostKey' }
        elseif ($debug -match 'Permission denied|Authentication failed|Too many authentication failures|No supported authentication methods') { $Connection.LastFailure='Authentication' }
        elseif ($debug -match 'timed out|Operation timeout') { $Connection.LastFailure='Timeout' }
        elseif ($debug -match 'Connection refused|Could not resolve hostname|No route to host|Network is unreachable|Connection reset|Connection closed') { $Connection.LastFailure='Connection' }
        else { $Connection.LastFailure='Privilege' }
        throw
    }
}
function Invoke-Remote($Connection,[string]$Action,[string]$Login,[string]$Token='', [string]$Key='', [switch]$DeferOutput, [string]$AccessPayload='') {
    Open-RemoteSession $Connection
    $group=$script:Registry.Group
    $t=$Token; if (-not $t) { $t='-' }
    $k=$Key; if (-not $k) { $k='-' }
    if ($Action -cnotmatch '^(inspect|grant|update|revoke|access)$' -or $Login -cnotmatch '^[a-z_][a-z0-9_.-]*$' -or $t -cnotmatch '^(?:-|[0-9a-f]{64})$' -or $k -cnotmatch '^(?:-|[A-Za-z0-9+/]+={0,2})$' -or $group -cnotmatch '^[a-z_][a-z0-9_-]{0,22}$') { throw 'Invalid remote operation arguments.' }
    $a=$AccessPayload; if (-not $a) { $a='-' }
    if ($a -cnotmatch '^(?:-|[A-Za-z0-9+/]+={0,2})$') { throw 'Invalid access payload.' }
    Write-SessionLine $Connection.Session "$Action $Login $t $k $group $a"
    $r=Read-SessionResponse $Connection.Session 'DONE'
    if (-not $DeferOutput) { foreach ($line in $r.Lines) { if ($line -notmatch '^LAM_') { Write-Host $line } } }
    return [pscustomobject]@{ Code=$r.Code; Lines=$r.Lines; Auth=$Connection.Auth; Failure=''; LiveOutput=$false }
}
function Inspect-Account($Connection,[string]$Login,[string]$Payload='') {
    $r=Invoke-Remote $Connection 'inspect' $Login '' $Payload
    if ($r.Code -ne 0) { throw "Remote inspection failed (exit $($r.Code))." }
    $state=''; $token=''; $origin=''; $same=$false; $health=$false; $fps=@(); $rules=@(); $editable=$false; $accessOK=$false; $sshPolicy=$false; $sshRules=@()
    foreach ($line in $r.Lines) {
        if ($line -cmatch '^LAM_STATE=(new|active|revoked|quarantine|unmanaged)$') { $state=$Matches[1] }
        elseif ($line -cmatch '^LAM_TOKEN=([0-9a-f]{64})$') { $token=$Matches[1] }
        elseif ($line -cmatch '^LAM_ORIGIN=(local|external)$') { $origin=$Matches[1] }
        elseif ($line -ceq 'LAM_SAME=1') { $same=$true }
        elseif ($line -ceq 'LAM_HEALTH=1') { $health=$true }
        elseif ($line -cmatch '^LAM_ALLOW=(.+)$') { $rules+=@($Matches[1]) }
        elseif ($line -ceq 'LAM_ALLOW_EDIT=1') { $editable=$true }
        elseif ($line -ceq 'LAM_ACCESS_OK=1') { $accessOK=$true }
        elseif ($line -ceq 'LAM_SSH_POLICY=1') { $sshPolicy=$true }
        elseif ($line -cmatch '^LAM_SSH_RULE=(.+)$') { $sshRules+=@($Matches[1]) }
        elseif ($line -cmatch '^LAM_FP=(SHA256:[A-Za-z0-9+/=]+)$') { $fps+=@($Matches[1]) }
    }
    if (-not $state -or -not $token) { throw 'Unexpected server response; no change attempted.' }
    return [pscustomobject]@{ State=$state; Token=$token; Origin=$origin; Same=$same; Healthy=$health; Fingerprints=($fps -join ', '); AllowRules=$rules; AllowEditable=$editable; AccessOK=$accessOK; SshPolicy=$sshPolicy; SshRules=$sshRules }
}
function Get-Record([string]$Login,[string]$Server) {
    if ($script:Registry.Users.ContainsKey($Login) -and $script:Registry.Users[$Login].Servers.ContainsKey($Server)) { return $script:Registry.Users[$Login].Servers[$Server] }
}
function Set-Record([string]$Login,[string]$Server,$Connection,[string]$State,[string]$Fingerprint,[string]$Detail) {
    if (-not $script:Registry.Users.ContainsKey($Login)) { $script:Registry.Users[$Login]=@{ PublicKey=''; KeyFingerprint=''; Servers=@{} } }
    $person=$script:Registry.Users[$Login]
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
function Show-AllowRules($Check,[string]$Login) {
    if (-not $Check.AllowRules.Count) { return }
    Write-Host ''
    Write-Host 'Existing SSH AllowUsers rules (all listed users and addresses):'
    foreach ($rule in @($Check.AllowRules | Sort-Object -Unique)) {
        $parts=$rule -split '@',2
        $source='Any source (subject to other policy)'
        if ($parts.Count -eq 2) { $source=$parts[1] }
        $mark=' '; if ($parts[0] -ceq $Login) { $mark='*' }
        Write-Host ('  {0} {1,-24} {2}' -f $mark,$parts[0],$source)
    }
    if (-not $Check.AllowEditable) { Write-Warning 'Complex or included AllowUsers policy; automatic editing is not supported.' }
}
function Select-AllowRules($Check,[string]$Login,[string]$Server) {
    $existing=@($Check.AllowRules | Where-Object { ($_ -split '@',2)[0] -ceq $Login } | Sort-Object -Unique)
    $addresses=@($Check.AllowRules | ForEach-Object { $p=$_ -split '@',2; if ($p.Count -eq 2) { $p[1] } } | Sort-Object -Unique)
    $allowAny=($addresses.Count -eq 0 -or $existing -ccontains $Login)
    $defaults=@()
    if ($allowAny) { $defaults=@('U') }
    else {
        for ($i=0; $i -lt $addresses.Count; $i++) {
            if ($existing -ccontains "$Login@$($addresses[$i])") { $defaults+=@([string]($i+1)) }
        }
        if (-not $existing.Count -and $addresses.Count -eq 1) { $defaults=@('1') }
    }
    while ($true) {
        Write-Host ''
        Write-Host "Allowed SSH sources for $Login on ${Server}:"
        for ($i=0; $i -lt $addresses.Count; $i++) {
            $address=$addresses[$i]
            $users=@($Check.AllowRules | Where-Object { $_.EndsWith("@$address",[StringComparison]::Ordinal) } | ForEach-Object { ($_ -split '@',2)[0] } | Sort-Object -Unique)
            $detail='new address'
            if ($users.Count) { $detail=$users -join ', ' }
            $current=''
            if ($existing -ccontains "$Login@$address") { $current=' [currently allowed]' }
            Write-Host ('  {0}. {1} ({2}){3}' -f ($i+1),$address,$detail,$current)
        }
        if ($allowAny) { Write-Host '  U. Any source (subject to other policy)' }
        Write-Host '  N. Add new IP address'
        Write-Host '  0. Cancel'
        $prompt='Select IP addresses (comma-separated numbers; N - new IP; 0 - cancel)'
        if ($allowAny) { $prompt='Select IP addresses (numbers; N - new IP; U - any source; 0 - cancel)' }
        $default=$defaults -join ','
        if ($default) { $prompt+=" [$default]" }
        $choice=(Read-Host $prompt).Trim()
        if ($choice -eq '0') { return }
        if (-not $choice) { $choice=$default }
        $tokens=@($choice -split '[,\s]+' | Where-Object { $_ } | Select-Object -Unique)
        if (-not $tokens.Count) { Write-Warning 'Select at least one address.'; continue }
        if ($tokens -contains 'U') {
            if (-not $allowAny -or $tokens.Count -ne 1) { Write-Warning 'Unrestricted access cannot be combined with IP addresses.'; continue }
            $desired=@($Login)
        } else {
            $valid=$true
            foreach ($token in $tokens) {
                if ($token -ieq 'N') { continue }
                if ($token -notmatch '^[1-9][0-9]{0,5}$' -or [int]$token -gt $addresses.Count) { $valid=$false; break }
            }
            if (-not $valid) { Write-Warning 'Invalid selection.'; continue }
            $selected=@()
            foreach ($token in $tokens) {
                if ($token -ine 'N') { $selected+=@($addresses[[int]$token-1]) }
            }
            if ($tokens -contains 'N') {
                while ($true) {
                    $value=(Read-Host 'New IPv4 or IPv6 address (Enter - finish, 0 - cancel new addresses)').Trim()
                    if (-not $value) { break }
                    if ($value -eq '0') { $valid=$false; break }
                    $ip=$null
                    if ($value -notmatch '^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]+)$' -or -not [Net.IPAddress]::TryParse($value,[ref]$ip)) { Write-Warning 'Enter a literal IPv4 or IPv6 address.'; continue }
                    if ($value -notmatch ':' -and $ip.ToString() -ne $value) { Write-Warning 'Use canonical dotted-decimal IPv4.'; continue }
                    $canonical=$ip.ToString()
                    $known=@($addresses | Where-Object { $parsed=$null; [Net.IPAddress]::TryParse($_,[ref]$parsed) -and $parsed.Equals($ip) })
                    if ($known.Count) { $canonical=$known[0] } else { $addresses+=@($canonical) }
                    $selected+=@($canonical)
                }
                if (-not $valid) { continue }
            }
            $desired=@($selected | ForEach-Object { "$Login@$_" } | Sort-Object -Unique)
        }
        if (-not $desired.Count) { Write-Warning 'Select at least one address; use Revoke to remove all access.'; continue }
        $add=@($desired | Where-Object { $existing -cnotcontains $_ })
        $remove=@($existing | Where-Object { $desired -cnotcontains $_ })
        if (-not $add.Count -and -not $remove.Count) { return [pscustomobject]@{ Changed=$false; Payload='' } }
        Write-Host ''
        Write-Host 'Proposed AllowUsers changes:'
        foreach ($rule in $add) { Write-Host "  + AllowUsers $rule" }
        foreach ($rule in $remove) { Write-Host "  - AllowUsers $rule" }
        if (-not (Confirm-Yes "Apply only these AllowUsers changes for $Login on ${Server}?")) { continue }
        return [pscustomobject]@{ Changed=$true; Payload=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($desired -join [char]10))) }
    }
}
function Process-Server([string]$Action,[string]$Login,[string]$Server,$Key) {
    $old=Get-Record $Login $Server
    $conn=Connect-Profile $Server $old
    if (-not $conn) { return 'Skipped' }
    $payload=''; if ($Key) { $payload=$Key.Payload }
    try {
        Write-Host ''
        $setupPersonal=$Action -in @('grant','update')
        try { $check=Inspect-Account $conn $Login $payload }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            Close-RemoteSession $conn
            $manual=Offer-ManualConnection $conn
            if (-not $manual) { throw }
            $conn=$manual
            $check=Inspect-Account $conn $Login $payload
        }
        Write-Host ''
        Write-Host "Account state: $($check.State)"
        Show-AllowRules $check $Login
        if ($Action -eq 'check') {
            if ($check.SshPolicy) {
                Write-Host ''
                $ipRules=@($check.AllowRules | Where-Object { $_ -match '@' })
                if (-not $check.AllowRules.Count) { Write-Host 'SSH source policy: no effective AllowUsers list in inspected context.' }
                elseif (-not $ipRules.Count) { Write-Host 'SSH source policy: AllowUsers contains no user@source rules.' }
                else { Write-Host 'SSH source policy: user@source rules present in AllowUsers (see above).' }
                foreach ($rule in $check.SshRules) { Write-Host "  $rule" }
                Write-Host 'Scope: inspected sshd settings only. Other Match contexts, host/network/cloud firewalls and SSH key options are not audited.'
            }
            if ($check.State -eq 'active' -and $check.Healthy -and $check.Fingerprints) {
                if ($old -and $old.Fingerprint -and $old.Fingerprint -ne $check.Fingerprints) { Write-Warning 'Server key differs from registry.'; return 'Failed' }
                Write-Host '[OK] Managed policy and key present. This is not a real employee login test.'; return 'OK'
            }
            if ($check.State -eq 'revoked' -and $check.Healthy -and $old -and $old.State -eq 'Revoked') { Write-Host '[OK] Managed access is revoked.'; return 'OK' }
            if ($check.State -eq 'new') { Write-Warning 'Account does not exist. Registry not changed.' }
            elseif ($check.Origin -eq 'external') { Write-Warning 'Existing non-local account (NSS/directory service); not covered by the local-account policy. Registry not changed.' }
            elseif (-not $check.Healthy -and $check.State -in @('active','revoked','quarantine')) { Write-Warning 'Account failed one or more checks above. Registry not changed.' }
            elseif ($check.State -eq 'active' -and -not $check.Fingerprints) { Write-Warning 'No recognized authorized SSH public key found. Registry not changed.' }
            elseif ($check.State -eq 'revoked') { Write-Warning 'Server reports revoked access, but the registry does not match.' }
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
        if ($setupPersonal) {
            Write-Host ''
            Write-Host "Administrator connection (not employee login): $($conn.User)"
            Offer-PersonalSetup $conn $Key $Login
        }
        $op=$Action
        $accessPayload=''
        if ($Action -eq 'grant' -and $check.AllowRules.Count) {
            if ($check.AllowEditable) {
                $selection=Select-AllowRules $check $Login $Server
                if (-not $selection) { return 'Skipped' }
                if ($selection.Changed) {
                    $accessPayload=$selection.Payload
                    if ($check.State -eq 'active') {
                        if (-not $check.Same) { Write-Warning 'Installed key differs from selected key. Review the key separately before editing access.'; return 'Failed' }
                        Set-Record $Login $Server $conn 'Pending' $check.Fingerprints 'AllowUsers edit started; verify if interrupted'
                        $accessResult=Invoke-Remote $conn 'access' $Login $check.Token $accessPayload
                        if ($accessResult.Code -ne 0) { Write-Warning 'AllowUsers edit failed; review the server.'; return 'Failed' }
                        $check=Inspect-Account $conn $Login $payload
                        $accessPayload=''
                    }
                }
            } elseif ($check.State -ne 'active' -or -not $check.AccessOK) {
                Write-Warning 'Review complex access rules manually before granting access.'
                return 'Failed'
            }
        }
        if ($Action -eq 'revoke') {
            if ($check.State -eq 'new') { Write-Warning 'Account absent. No revocation performed; review this server manually.'; return 'Failed' }
            # Revoked accounts may have incomplete cleanup; run idempotent revocation again.
        } elseif ($check.State -eq 'active') {
            if (-not $check.Healthy) { Write-Warning 'Managed policy is not healthy. No changes.'; return 'Failed' }
            if ($check.Same) {
                Set-Record $Login $Server $conn 'Active' $Key.Fingerprint 'Existing access verified'
                Write-Host '[OK] Key matches; no changes.'; return 'OK'
            }
            if ($Action -eq 'grant') { Write-Warning 'Installed key differs from selected key. Use Update SSH key to replace it.'; return 'Failed' }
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
        $r=Invoke-Remote $conn $op $Login $check.Token $payload -AccessPayload $accessPayload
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
            Set-Record $Login $Server $conn 'Active' $Key.Fingerprint "$op verified"
        }
        return 'OK'
    } finally {
        Close-RemoteSession $conn
    }
}
function Show-Registry {
    if (-not $script:Registry.Users.Count) { Write-Host 'Registry is empty.'; return }
    foreach ($name in @($script:Registry.Users.Keys | Sort-Object)) {
        Write-Host "`n$name"
        $person=$script:Registry.Users[$name]
        if ($person.PublicKey) { Write-Host "  Registered public key: $($person.KeyFingerprint)" }
        else { Write-Host '  No public key stored; import when needed.' }
        foreach ($server in @($person.Servers.Keys | Sort-Object)) {
            $r=$person.Servers[$server]
            Write-Host ('  {0,-22} {1,-9} {2}  {3}' -f $server,$r.State,$r.LastAttempt,$r.Fingerprint)
            if ($r.State -eq 'Pending') { Write-Host "    $($r.Detail)" }
        }
    }
}
# Prevent concurrent writers without leaving an extra persistent settings file.
$hashProvider=[Security.Cryptography.SHA256]::Create()
try { $lockHash=[BitConverter]::ToString($hashProvider.ComputeHash([Text.Encoding]::UTF8.GetBytes($LegacyRegistryPath.ToLowerInvariant()))).Replace('-','') } finally { $hashProvider.Dispose() }
$mutex=[Threading.Mutex]::new($false,"Local\LinuxAdminManage-$lockHash")
$locked=$false
try {
    try { $locked=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked=$true }
    if (-not $locked) { throw 'Another instance is using this registry.' }
    Write-Host '=== Linux administrator management v3.5.0-test.9 ==='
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
        Write-Host ''
        $login=Choose-Login $action; if (-not $login) { continue }
        $key=$null
        if ($action -in @('grant','update')) { Write-Host ''; $key=Select-Key $login $action; if (-not $key) { continue } }
        Write-Host ''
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
                    if ($status -eq 'OK') {
                        if ($key) { Save-SelectedEmployeeKey $login $key }
                        $ok++
                    } elseif ($status -eq 'Skipped') { $skipped++ } else { $failed+=@($server) }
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
