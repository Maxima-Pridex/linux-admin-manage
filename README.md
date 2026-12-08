# Linux Admin Manage

[Русская документация](README.ru.md)

Manage personal local Linux administrator accounts on multiple servers from a Windows workstation using PowerShell and OpenSSH. No management agent or permanent management scripts are required on the servers.

**Status:** v3.5.0 — stable version. The tool has been developed through practical deployments, but has not undergone a comprehensive compatibility or security audit. Test on a disposable VM before production use.

## Features

- Grant, restore, update and revoke access across a list of hosts, IP addresses or SSH aliases.
- Dedicated local administrator accounts with SSH public-key authentication and full passwordless sudo (`NOPASSWD: ALL`).
- Connect as root or an existing administrator with password-protected or passwordless sudo.
- Reuse one privileged SSH session per server operation for inspection, changes and verification, avoiding repeated sudo authentication.
- Mandatory configurable group name, without a built-in default.
- Separate active and revoked groups; preserve the account and home directory on revocation.
- A single local PowerShell data file tracks access per server and records incomplete operations.
- Verify managed account configuration, compare public-key fingerprints and retry failed servers.
- Optionally append your own public key within the existing SSH session and save a new SSH profile, with a backup of an existing SSH configuration.
- Existing unmanaged local users and directory-service users are not adopted or modified by employee account management.

## Requirements

- Windows with Windows PowerShell 5.1 or PowerShell 7 and the OpenSSH Client (`ssh.exe`, `ssh-keygen.exe`).
- Linux with Bash, OpenSSH server, systemd, sudo, util-linux and standard account-management utilities; `/etc/ssh/sshd_config.d` and `/etc/sudoers.d` must be supported by the active configurations. SSH must use PAM for managed accounts.
- An existing trusted SSH connection as root, or an account able to run the required Bash commands as root through sudo (with or without a password, including preservation of `SSH_CONNECTION`). The current session protocol requires sudo to support reading the password from standard input without a remote terminal (`sudo -S`).
- An independently available recovery console or administrative session.

Ubuntu and CentOS Stream / RHEL-family systems are the intended targets. Other systems, unusual SSH configurations and older versions are not certified. Directory services such as AD, LDAP, SSSD and Winbind are outside the account-management scope.

## Quick start

1. Save `linux-admin-manage.ps1` in a dedicated local folder. Obtain the employee's **public** OpenSSH key (`*.pub`, exactly one key per file). It may be in the script folder or any other location. Never request the employee's private key.
2. Open PowerShell in that folder and run:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\linux-admin-manage.ps1
   ```

   This execution-policy option applies to the launched process only. Review the script before running it.
3. On the first run, enter a unique, dedicated local group name, e.g. `linux-admins`. There is no default. Use a name that is not already assigned to unrelated users. The name is saved in `linux-admin-manage.psd1`.
4. Select **Grant / restore access**, enter a personal login (e.g. `j.smith`), choose the public key and enter the server list, for example:

   ```text
   lab-01, lab-02, 192.0.2.10
   ```

   Use your existing administrative SSH login. If direct root login is disabled, specify your own sudo-enabled account instead of accepting the `root` default. Verify the server fingerprint through a trusted independent channel on the first connection.
5. Verify the employee can log in separately using their own private key and run `sudo -n id -u` (expected result: `0`). The management script does not perform that end-to-end employee login test.

## Menu

| Action | Description |
| --- | --- |
| Grant / restore access | Create a managed local account or restore an eligible managed account. |
| Update SSH key | Replace the managed employee's `authorized_keys` after confirmation if the key differs. |
| Revoke access | Revoke managed SSH and sudo access, expire/lock the account and attempt to terminate its processes. |
| Show registry | Display locally recorded account/server states. |
| Check access on servers (read-only) | Inspect managed account policy and public keys without changing account access. |
| Configure my SSH connection / public key | Append your own public key without replacing existing entries; optionally save an SSH profile. No sudo elevation is required. |

For grant/update, personal SSH setup is offered after the initial account inspection, before employee access is changed. A new profile and your own key can be configured with one confirmation. Your key is appended as the originally authenticated user within the existing session; a separate non-interactive SSH connection verifies key authentication without requesting another password. Existing working key authentication and profiles require no extra prompts. Read-only checks and revocation do not offer this setup.

Failed hosts do not normally stop the batch. Retry only failed hosts if desired. Ctrl+C cancels the run; inspect pending operations before retrying.

## SSH authentication and sudo

The management account and the managed employee accounts have different requirements. Your existing management account may use password-protected sudo; managed employee accounts still use public-key SSH authentication and passwordless sudo.

Each server operation opens one privileged SSH session: authenticate to SSH, obtain root privileges if needed, inspect the account, perform the requested change and verify the result. The session is then closed. Personal key setup can also be performed within that session without repeating password-based SSH authentication. The standalone personal connection setup (menu item 6) uses an unprivileged session.

Expected password prompts for one successful server operation:

| Management account | SSH password | sudo password |
| --- | ---: | ---: |
| root, password authentication | 1 | 0 |
| root, public-key authentication | 0 | 0 |
| Password authentication, password-protected sudo | 1 | 1 |
| Public-key authentication, password-protected sudo | 0 | 1 |
| Public-key authentication, passwordless sudo | 0 | 0 |

These counts assume successful authentication on the first attempt, an available private key or agent when using key authentication, and no additional authentication factors. SSH may separately request a private-key passphrase. SSH and sudo are independent; their passwords are not automatically reused. Retries and new server operations may require authentication again.

To avoid the SSH password prompt on future connections, use **Configure my SSH connection / public key** or accept the personal-key setup offered during grant/update. There is no need to enable root SSH login or remove sudo password protection solely to use the tool.

## Configuration and registry

When upgrading from `admin-manage.ps1`, close the old script and run `linux-admin-manage.ps1` from the same folder. The legacy `admin-manage.psd1` is validated, backed up and renamed automatically. If both registry files exist, startup stops without changing either. Archive the old script to avoid accidentally creating a second registry.

`linux-admin-manage.psd1` is generated next to the script and loaded as data with `Import-PowerShellDataFile`. It contains the chosen group, employee logins, normalized public keys and fingerprints, connection details, per-server states and timestamps. It does not contain passwords or private-key contents.

For **Grant / restore**, a valid registered public key is reused automatically. If none is registered, a local `<login>.pub` is suggested when available; another local file or any explicit `.pub` path can be selected. **Update SSH key** requires an explicit key choice (the registered key can be selected to finish an interrupted update). The key is validated and saved in the registry after a successful server operation. The registered key is the selected key, not proof of installation: each server retains its own state and fingerprint. **Revoke** and **Check** do not require a key file or key selection. Original `.pub` files are never copied, modified or deleted. Own SSH keys stay in their original location. The same public key can be used on different servers; grant and key-update operations reject duplicate keys belonging to other managed accounts on the same server. Automatic editing of literal IP-based AllowUsers rules requires Python 3 on the server.

On first start with a schema 1 registry, the script creates a local `linux-admin-manage.psd1.schema1.*.bak` backup, imports only legacy public keys whose fingerprints match, and upgrades to schema 2. Missing or changed keys are reported; existing server records are retained and a correct `.pub` can be imported later. Keep the backup for rollback; older versions cannot open schema 2.

- `Active`: managed access was verified by configuration inspection.
- `Revoked`: managed revocation was verified by inspection.
- `Pending`: a change was started but has not been verified successfully; review it.

Back up the registry securely. It is an operational record, not a discovery system or an authoritative directory. Hosts entered under different aliases may appear as separate records. The registry cannot track access created outside the script. Changing the `Group` setting does not migrate or revoke previously granted access. Use the same group name to manage existing deployments.

For `linux-admins`, the tool uses the groups `linux-admins` and `linux-admin-revoked`. For names not ending in `-admins`, the revoked group is formed by appending `-revoked`.

On Linux the tool creates or uses:

- `/etc/sudoers.d/<group>` — managed sudo policy;
- `/etc/ssh/sshd_config.d/00-<group>.conf` — managed SSH policy;
- the user's `.ssh/authorized_keys` — employee key;
- `/var/log/admin-management.log` — operation log.

It also uses transient runtime files and a lock under `/run`. Existing conflicting configuration or invalid sudo/SSH configuration is a reason to stop the operation on that server; unrelated configuration is not automatically repaired. Before granting access, a temporary comment-only file (if necessary) and the OpenSSH configuration trace are used to check whether the managed SSH configuration is included. This check is conservative and does not reload SSH. If inclusion cannot be confirmed, inspect the global `Include` directives, back up the main configuration and consider adding an explicit include for the managed file. Validate with `sshd -t` and retain independent recovery access. For existing simple global `AllowUsers` lists in the main `sshd_config`, the tool can propose changes for the selected employee, with explicit confirmation, backup, validation and rollback. It does not create a new allowlist when none exists or edit firewall rules. Complex policies require manual review. Effective employee policy is still checked after group assignment.

## Security and limitations

A configured, unlocked local password is reported as a warning, not a failed SSH policy check. Managed SSH access must still use public keys only. New managed accounts have password authentication disabled locally; empty password fields fail the check. Firewall and network restrictions are not audited by the tool.

- **Full sudo is equivalent to root.** Use this tool only for trusted administrators. Revocation is not a guarantee against a previously privileged person who created alternative accounts, keys, services or root processes. Review the host independently after offboarding; rebuild if trust is lost.
- This is not a privileged access management system or tamper-resistant audit system. A root administrator can modify local logs and policies.
- The employee key is the managed account's sole intended SSH key. Updating it replaces the account's existing `authorized_keys`; personal-key setup uses a separate append-only workflow. Key updates do not terminate existing sessions.
- Revocation can stop user-owned processes, including work or services launched by that account. It preserves the account and home directory. It cannot reliably terminate all processes that have already become root.
- SSH host-key verification remains enabled. Verify unexpected host-key changes through a trusted independent channel; do not blindly remove `known_hosts` entries.
- SSH passwords are handled by OpenSSH. If sudo requires a password, the script reads it with a masked PowerShell prompt and passes it to `sudo -S` over the encrypted SSH connection. Temporary password buffers are cleared after use. Passwords are not intentionally saved in the registry, logs, command-line arguments or files.
- The privileged session exists only for the current server operation. If it is interrupted during a change, inspect the recorded `Pending` state before retrying.
- A successful policy check is not proof of actual login or effective access in every network/PAM configuration. Maintain independent recovery access; test both grant and revoke on a lab VM.
- Protect the local registry, SSH configuration, backups and key files. Never commit them to a public repository.

## Contributing

When reporting a problem, include the script version, PowerShell and OpenSSH versions, Linux distribution and a sanitized error log. Remove real logins, hostnames, addresses, fingerprints and all credentials from reports.

## License

Released under the [MIT License](LICENSE).

Maxima Pridex is a brand of MTG. Business Solutions.
