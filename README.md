<p align="center">
  <img src="authswitch/icons/hicolor/scalable/apps/dev.authswitch.AuthSwitch.svg" width="128" alt="Auth-Switch logo">
</p>

<h1 align="center">Auth-Switch</h1>

<p align="center">
  Switch between Proxmox VE, Synology DSM and Docker Hub accounts with one click.<br>
  <b>English</b> · <a href="README.de.md">Deutsch</a>
</p>

<p align="center">
  <img src="docs/screenshot.png" width="480" alt="Auth-Switch window">
</p>

A small GTK app that keeps Proxmox VE API tokens and Synology DSM accounts safe
and switches the active account per server – in the window, on the command line, for other tools such
as Terraform or Ansible, and for AI assistants through the bundled MCP server.
Auth-Switch is based on [Git-Switch](https://github.com/SoulInfernoDE/gitswitch).

## Features

- Accounts are API tokens (`user@realm!name`); several per server, one active
- Synology DSM accounts as well: a DSM user and its password, two-factor
  sign-in asked for once, DSM version and model at a glance, and tools for the
  DSM Web API in the MCP server
- Docker Hub accounts with a token that can do nothing but read; any other token
  is refused (see [Docker Hub accounts](#docker-hub-accounts))
- Finds Proxmox VE servers in your local networks when you add an account
- Shows per account whether the token still works, the Proxmox VE version and
  how long the token stays valid – its own expiry date or that of its user,
  whichever comes first – with a warning two weeks ahead, and whether the
  token has its own rights (privilege separation) or those of its user
- Servers with a self-signed certificate – the Proxmox VE default – are pinned
  to the fingerprint you confirmed once
- Adjust what a token may do with switches – read, use or manage guests, manage
  storage, accounts, networks or nodes (Proxmox VE roles)
- Deny a token access to single guests, storages or nodes from a list beside
  the accounts; start, shut down, restart or stop guests and copy files into and
  out of them from the same list
- Checks the subscription when an account is added and shows whether the
  server uses the enterprise or the no-subscription repository; without a
  subscription it can switch the repositories and remove the "No valid
  subscription" notice for good
- Shows pending updates per node, upgrades a node and sets the default language
  of the web interface
- Sets up SSH as root for your own terminal and switches it on and off
- Changes the password of an account inside a VM or container, or renames it
  without leaving the old name behind
- Runs other tools with the active account: `auth-switch exec -- terraform plan`;
  with `--synology` a program gets a DSM session of its own instead of the password
- MCP server with read and write access to the Proxmox VE API
- Leak check: finds token secrets, server addresses, your real e-mail address
  and similar private data before they are published
- Looks for a newer version on start
- Soft sound effects, English and German interface

## Install

Requires Python ≥ 3.10, GTK 4, libadwaita ≥ 1.4, libsecret and a running
keyring (GNOME Keyring, KWallet or similar).

**Debian / Ubuntu / Linux Mint** – download the `.deb` from the
[releases page](../../releases) and install it:

```bash
sudo apt install ./auth-switch_0.5.1_all.deb
```

**Other distributions** – install PyGObject, GTK 4, libadwaita and libsecret
from your package manager, then:

```bash
pipx install --system-site-packages auth_switch-0.5.1-py3-none-any.whl
```

## Adding an account

1. In the Proxmox VE web interface open **Datacenter → Permissions → API
   Tokens** and add a token. *Privilege Separation* is ticked by default: such
   a token has no rights until you grant them to the token itself. For a
   management token of `root@pam` – needed for permissions, repositories,
   updates and language – untick it; for a limited token keep it and grant
   roles with **Permissions…**. Auth-Switch tells you if a new token has no
   rights at all.
2. In Auth-Switch press **+**. Auth-Switch searches your local networks for
   Proxmox VE servers and fills in the address of the first one it finds;
   choose another from the list or type an address. A dot below the address
   shows while you type whether it answers: green for Proxmox VE (with node
   and port), yellow for another web server, red for no answer. A bare name
   such as `pve.example.com` means port 8006; if nothing answers there, port
   443 is tried too, where a server behind a reverse proxy answers, and used
   when it does. An address with `https://` but no port means 443, as in a
   browser. Then enter the token ID (`user@realm!name`) and the secret.
3. If the server's certificate is not trusted by your system, Auth-Switch
   shows its SHA-256 fingerprint. Compare it with **Node → System →
   Certificates** or `pvenode cert info` on the server and confirm only if it
   matches.

## Synology DSM accounts

Choose **Synology DSM** as the kind of server when adding an account. DSM has
no API tokens, so an account is a DSM user and its password; a user of its own
for Auth-Switch with only the rights it needs is safest. The search finds DSM
in your local networks on port 5001, and the dot below the address works as
for Proxmox VE. A bare name means port 5001, an address with `https://` and no
port means 443.

With two-factor sign-in, Auth-Switch asks for the code once and DSM then lists
it as a trusted device (DSM: **Personal → Security → Trusted devices**); later
sign-ins need no code. The password and the device token stay in the system
keyring only; sessions are kept in memory and opened again when DSM ends them.
The self-signed certificate of DSM is pinned like that of Proxmox VE. Each
account shows the DSM version and the model; its menu opens the web interface,
takes a new password or removes the account – removing also deletes the device
token.

## Docker Hub accounts

A personal access token of Docker Hub is good for **every** repository of its
account, private ones included, and cannot be narrowed down to one. Auth-Switch
therefore only takes tokens that can do nothing but read (`Read-only` or
`Public Read-only`), so whatever goes wrong, nothing on Docker Hub can be
overwritten, deleted or made public with them.

Choose **Docker Hub** as the kind of server and enter the user name, the token,
an image of this account and, if you like, the expiry date. Before the token is
stored and again before every use, Auth-Switch asks Docker Hub's sign-in service
(`auth.docker.io`) what the token would be allowed to do with that image. Unless
the answer is "pull" and nothing else, the token is refused; passwords and other
kinds of token are refused before anything is sent. The image itself, the
registry and the Docker Hub API are not contacted. Use a public image if the
token is `Public Read-only`.

Token and image name are kept in the system keyring only. A `Read-only` token
can still read private images, so give it a short life and remove it when it is
no longer needed. Auth-Switch has no function that pushes, deletes or changes
anything on Docker Hub, neither in the window nor in the MCP server.

## Permissions

**Permissions…** in the menu of an account shows switches for the built-in
Proxmox VE roles, for example *Use guests* (PVEVMUser), *Manage guests*
(PVEVMAdmin) or *Manage accounts* (PVEUserAdmin), and grants or revokes them for
the token on the whole server (path `/`). Rights on other paths stay as they
are. Changing permissions needs an account that may modify them, usually a
token of `root@pam`; the dialog uses another account of the same server for
that and lets you pick it. A token without privilege separation always has all
rights of its user, so the dialog points this out.

### Access to single guests

The lock button in an account's entry opens a list on the right of the window
with every virtual machine, container, storage and node of the cluster. Switching one off denies
the token access to it with the *NoAccess* role, which overrides broader
rights such as a role on `/`; switching it on again removes that entry. Like
the roles, this is changed with another account of the server, selectable at
the bottom of the list. The list shows whether each guest is running and stays
open while you work with it – dialogs open above it. The window grows by the
list and shrinks again when it closes: with its close button, the lock button,
a click on the accounts or Escape.

The MCP server keeps to these blocks itself as well: it refuses calls that touch
a blocked guest, storage or node and leaves them out of lists. That also works
for a token without privilege separation, which the server does not restrict –
but only for the MCP server, not for `auth-switch exec` or other tools. For
such a token **Enforce on the server** grants it *Administrator* on `/` and then
turns on privilege separation: it keeps all rights, and its blocks apply to
every access. A token that blocked a resource for itself loses the right to
change permissions there; to lift the block, Auth-Switch briefly turns privilege
separation off and on again.

## Servers without a subscription

After an account is added – and any time with **Subscription and
repository…** in its menu – Auth-Switch shows a checklist for the server:

- **Subscription** of every node.
- **Package repositories:** without a subscription, *Switch over* enables the
  no-subscription repositories (Ceph included) and disables the enterprise ones
  through the Proxmox VE API – for PVE 8 `.list` and PVE 9 `.sources` files
  alike.
- **"No valid subscription" notice:** read from the file the web interface
  serves to everyone, so the checklist shows the real state, also after
  updates. It also recognises the common recipe that comments out the dialog,
  which silently stops the actions behind it, such as adding a repository.

Removing or repairing the notice changes a file on the node and installs an APT
hook (`/usr/local/sbin/pve-subscription-notice-hook` and
`/etc/apt/apt.conf.d/99-pve-subscription-notice`) that keeps the change after
every update of `proxmox-widget-toolkit`. It only changes the subscription
check, so the actions behind the notice keep working, and it undoes the
commented-out dialog of other recipes; the file it changed last is kept as
`proxmoxlib.js.auth-switch.orig`. Because this needs root, there are three ways,
and the dialog shows the script before anything runs:

- **Run with password:** enter the password of `root@pam`. Auth-Switch signs in
  once, runs the script in the node's own root console – the one behind Node →
  Shell – over the HTTPS connection whose certificate you confirmed, and
  forgets the password and the session right away. With two-factor
  authentication it asks for the one-time code. No SSH is involved.
- **Over SSH**, if SSH as root already works with your keys and a known host
  key.
- **Do it myself:** copies a one-line command and opens the web interface; sign
  in, open the node's Shell and paste it. The checklist notices by itself when
  the notice is gone.

Reading needs the right `Sys.Audit` on the nodes and switching repositories
`Sys.Modify`, usually with a token of `root@pam`.

## Updates and language

**Updates and language…** in an account's menu shows the Proxmox VE version and
the pending updates of every node and sets the default language of the web
interface for the whole cluster – or leaves it to the browser.

**Upgrade** installs all pending updates of a node with `apt dist-upgrade`, the
same as the Upgrade button of the web interface. One click is enough: if SSH as
root works – with the key of **SSH for my terminal** or your own – the upgrade
runs straight away with a progress note. Otherwise it offers the web interface's
upgrade console, where you see every step after signing in, and the SSH setup.

When a newer kernel is installed than the one running, the node shows *reboot
pending* and a **Reboot** button, and after an upgrade Auth-Switch asks right
away. The question lists the running guests: they are shut down first, and
those marked *start at boot* come back by themselves. Auth-Switch then waits
and tells you when the node answers again. It stays within the installed major version; for the
next one the dialog links the official upgrade guide, because a major upgrade
needs preparation that should not run unattended.

Reading needs `Sys.Audit`, changing the language and checking for updates
`Sys.Modify`, usually with a token of `root@pam`.

## SSH for your own terminal

**SSH for my terminal…** in an account's menu sets up `ssh NAME` as root for the
server, for example to work in a terminal that suits you better than the web
console. Auth-Switch creates a key for this server only, lets root on the server
trust it through the root console (with the root password, used once), and takes
the server's SSH host key over the HTTPS connection you already confirmed, so
there is no blind "yes" for an unknown host. It adds one `Include` line at the
top of `~/.ssh/config`; its own entries live in `~/.ssh/auth-switch/`.

The private key is kept in the system keyring. **Off** deletes the copy ssh uses
and its entry right away, so ssh can no longer log in with it; the keyring and
the server keep the key, so **on** works again without the password. **Remove**
takes the key off the server and out of the keyring. Switching off never locks
the keyring itself.

While access is on, any program running as you – including an AI assistant
with shell access – can log in as root without asking; the window says so in a
highlighted note. The MCP server has no tool for it and is not told about it.

## User accounts inside guests

Each virtual machine and container in that list has a **User accounts…**
button. It lists the accounts people sign in with – enabled local users on
Windows, root and regular users on Linux – and offers:

- **Change password:** for VMs through the guest agent's own password call, for
  containers by handing the password to `chpasswd` on standard input; it never
  appears on a command line inside the guest and Auth-Switch does not store it.
- **Rename:** shows a preview first, then renames the account cleanly.
  On Windows: account, display name (if one was set), profile folder and its
  registry entry, and the old profile path in the user's registry files
  (`NTUSER.DAT`, `UsrClass.dat`) and in the system registry, in every spelling
  (also `\\?\Volume{…}\Users\…`, as Windows Search uses it). On Linux: account,
  primary group, home directory, display name, crontab, mailbox, subordinate
  ids, sudo rules (only kept if `visudo` accepts them), the old home path in
  the account's settings files and the backups of the account files.
  Afterwards it lists any place that still names the old account; log files
  are counted but left as they are. The account has to be signed out;
  programs an ended session left running are stopped.
- **Computer name:** for VMs the dialog shows the guest's computer name and
  whether it matches the VM name; **Use VM name…** gives it that name. Windows
  takes it after a restart, which the dialog offers right away; names longer
  than 15 characters are shortened for older network services (NetBIOS). On
  Linux the host name and the `127.0.1.1` line of `/etc/hosts` change without a
  restart. Containers always carry their name, Proxmox VE sets it.

VMs need a running QEMU guest agent. Containers have none, so they are reached
with `pct exec` over the access of **SSH for my terminal**, which must be on.

## Power and files

Next to **User accounts…**, every guest in the list has two more buttons:

- **Start, shut down…:** a stopped guest can be started; a running one shut
  down or restarted – both ask the system in the guest – or stopped at once,
  like a power cut. The list shows the new state afterwards.
- **Transfer files…:** copies files into a folder of the guest (several at
  once) or a file out of it to a place you choose. The Downloads folder of the
  first account people sign in with is suggested. Uploaded files get the owner
  of the folder they land in. Containers stream the file over **SSH for my
  terminal**; VMs go through the QEMU guest agent in parts of 45 KiB, so large
  files take a while there.

## How secrets are protected

- A secret is stored in the system keyring only – never in a file, a command
  line or a log. Without a keyring the account is not added.
- It is sent only to its own server, only over HTTPS. For a pinned server the
  certificate is checked against the confirmed fingerprint before anything is
  sent; a changed certificate stops the request.
- Redirects are not followed, and API endpoints that issue tickets or new
  credentials are blocked.
- The window, the command line and the MCP server never show a secret.
  `auth-switch exec` hands it only to the environment of the program it
  starts.

## Usage

```bash
auth-switch                        # open the window
auth-switch list                   # accounts as JSON
auth-switch switch root@pam!ops    # switch from the shell
auth-switch exec -- terraform plan # run a tool with the active account
auth-switch exec --synology -- ./backup.py  # … with the active DSM account
auth-switch exec --docker-hub -- skopeo copy …  # … with the active Docker Hub account
auth-switch leak-check             # check what the next push would publish
```

`auth-switch exec` sets the variables of the common tools:
`PROXMOX_VE_ENDPOINT` and `PROXMOX_VE_API_TOKEN` (Terraform provider bpg),
`PM_API_URL`, `PM_API_TOKEN_ID` and `PM_API_TOKEN_SECRET` (Terraform provider
Telmate) and `PROXMOX_HOST`, `PROXMOX_PORT`, `PROXMOX_USER`,
`PROXMOX_TOKEN_ID` and `PROXMOX_TOKEN_SECRET` (Ansible). Those tools verify the
certificate themselves, so for them a certificate your system trusts is
recommended.

With `--synology` the program gets the active Synology DSM account instead.
Auth-Switch signs in itself – with two-factor sign-in through its device token
– and hands over only a session of its own: `SYNOLOGY_URL` (also as
`SYNOLOGY_HOST`, as the Terraform provider for Synology expects it),
`SYNOLOGY_USER`, `SYNOLOGY_SID` and `SYNOLOGY_SYNOTOKEN`, which goes along as
the `X-SYNO-TOKEN` header. For a pinned certificate `SYNOLOGY_FINGERPRINT`
holds its SHA-256 fingerprint, so the program can check it. When the program
ends, the session is signed out. The password stays in the keyring; only with
`--password` does the program get it as `SYNOLOGY_PASSWORD`, for tools that
sign in themselves – with two-factor sign-in those usually still ask for a code.

With `--docker-hub` the program finds a sign-in file of the active Docker Hub
account where docker (`DOCKER_CONFIG`) and podman, buildah and skopeo
(`REGISTRY_AUTH_FILE`) look for it; `DOCKERHUB_USER` and `DOCKERHUB_IMAGE` hold
the user name and the image entered for checking. The file lies in memory, in
your runtime directory, and is gone when the program ends.

## MCP server

Press **Copy entry** in the window and add it to the configuration of your MCP
client, or register `auth-switch-mcp` as a stdio server. If Claude Code or
Claude Desktop is installed, the window also shows a **Claude Code integration**
switch that registers the server in both and removes it again. Tools:

| Tool | Purpose |
| --- | --- |
| `list_proxmox_accounts` | Accounts per server, the active one, token validity, expiry date and privilege separation, version |
| `switch_proxmox_account` | Activate another token |
| `proxmox_api_get` | Read from the API: nodes, guests, storage, tasks … |
| `proxmox_api_write` | Change things: start/stop guests, snapshots, configuration … |
| `list_synology_accounts` | DSM accounts per NAS, the active one, whether it can sign in, DSM version and model |
| `switch_synology_account` | Activate another DSM user |
| `synology_api_get` | Read from the DSM Web API: system, storage, shares, packages … (only reading methods) |
| `synology_api_write` | Change things through the DSM Web API: start packages, change settings … |
| `list_dockerhub_accounts` | Docker Hub accounts, the active one and the expiry date; Docker Hub is not asked |
| `check_for_leaks` | Check text, files or the next push for private data |

Reading and writing are separate tools so that reading can be allowed
permanently while changes still ask for confirmation. Calls run with the
permissions of the active token or DSM user, so an account with limited rights
limits what the assistant can do. The DSM tools take an API, a method and its
version as DSM documents them; parts of the DSM API that hand out sessions,
passwords or second factors are blocked.

## Leak check

| Severity | What is found |
| --- | --- |
| `secret` | The secrets of your tokens, your DSM passwords (from 8 characters) and device tokens, other access tokens, private keys, references to your Forgejo servers outside Forgejo |
| `private` | Addresses of your Proxmox VE servers and Synology NAS, your real git e-mail address, paths in your home directory |
| `review` | Other e-mail addresses, the computer name, private network addresses, internal host names |

Your Forgejo servers stay inside Forgejo: their host names and addresses may
appear only in content for one of them, never on GitHub, GitLab or anywhere
else, whatever `leak_allow` says. Auth-Switch takes them from `forgejo_hosts`
in its config and from the Forgejo accounts of Git-Switch, if installed. A
working copy whose push target is one of them may mention them; for text or
files pass the target with `--destination` (or `destination` in
`check_for_leaks`).

`auth-switch leak-check` exits with status 1 if it finds something, so it works
as a git `pre-push` hook. Entries under `leak_allow` in
`~/.config/auth-switch/config.json` are ignored. Terms you want to keep out of
published content can be listed there as well and allowed in exactly one
repository:

```json
"restricted": {
  "terms": ["Example Tool"],
  "files": ["EXAMPLE.md"],
  "repository": "git.example.com/you/notes"
}
```

The check reads text only; it cannot see what a screenshot shows.

## Updates

The window and the MCP server ask GitHub for the latest release on start and
then every 30 minutes while they run, without using any account; GitHub only
answers whether anything changed since the last time. **Refresh** asks right
away. A newer release shows as a banner in the window and as a notice in the
MCP server's answers. When a newer version is already installed but the window
still runs the old one, the banner offers **Restart**. Turn the check off with
**Check for updates on start**. Nothing is installed automatically.

## Development

Program texts live in gettext catalogs under `authswitch/locale/`; English is
the source language and the fallback.

```bash
/usr/bin/python3 -m unittest discover -s tests
packaging/update-translations.sh   # extract program texts, update and compile the catalogs
packaging/build-deb.sh
packaging/release.sh <notes file> [<forgejo host> <forgejo owner/repo>]   # build, release on GitHub, copy to the mirror
```

## License

MIT
