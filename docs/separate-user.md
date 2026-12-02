# Run scopedmail as a separate OS user

In this setup, the agent can run scopedmail but cannot read its config or its credentials. It cannot read or change the audit log file either. Through `scopedmail audit tail`, it can read the records of its own account, which lets it review what it did. The steps assume Linux, a service user named `scopedmail`, and an agent user named `agent`. Adjust the names and paths for your system.

1. Create the service user with no login shell:

   ```sh
   sudo useradd --system --create-home --shell /usr/sbin/nologin scopedmail
   ```

2. Put the config, the password file, and the audit log in that user's home, readable only by that user:

   ```sh
   sudo -u scopedmail mkdir -p -m 700 /home/scopedmail/.config/scopedmail /home/scopedmail/.secrets
   sudo -u scopedmail sh -c 'umask 077; cat > /home/scopedmail/.secrets/gmail'   # paste the app password, then Ctrl-D
   ```

   Use absolute paths in this config. Some `sudo` setups keep the caller's `HOME`, and `~/` would then point at the agent's home.

   ```toml
   audit_log = "/home/scopedmail/.local/state/scopedmail/audit.jsonl"

   [accounts.gmail]
   host = "imap.gmail.com"
   username = "you@gmail.com"
   auth = "password"
   password_cmd = ["/bin/cat", "/home/scopedmail/.secrets/gmail"]
   files_dir = "/srv/scopedmail-files"

   [accounts.gmail.policy]
   allow = ["Agent"]
   ```

   A keyring tool such as `secret-tool` usually needs a desktop session, which a service user does not have. A file with mode 0600 owned by the service user is the simplest secret store here.

3. Create the directory that `files_dir` names, outside the service user's home. It holds every file the agent hands to scopedmail and every file scopedmail writes for the agent. Both users need access to it. For example:

   ```sh
   sudo install -d -o scopedmail -g agent -m 2770 /srv/scopedmail-files
   sudo usermod -aG agent scopedmail
   ```

   If you can, put this directory on a different file system from `/home/scopedmail`. Then the agent cannot hard link a service-user file into it. scopedmail also refuses a file with more than one link. On Linux, check that `sysctl fs.protected_hardlinks` prints `1`.

   scopedmail creates files it writes with mode 0600, so the agent cannot read them. The agent can still attach such a file to a message with `send --attach`. To read an attachment's content, the agent can use the text that `read` returns. Do not leave the password file, the config, or the audit log in `files_dir`. scopedmail refuses a config whose `files_dir` holds the config file or the audit log, but it does not look at the password file. [File paths](reference.md#file-paths) describes the rules.

4. Install a root-owned wrapper at `/usr/local/bin/scopedmail-agent` with mode 0755:

   ```sh
   #!/bin/sh
   exec /usr/bin/env -i /usr/local/bin/scopedmail --config /home/scopedmail/.config/scopedmail/config.toml -- "$@"
   ```

   `env -i` starts scopedmail with an empty environment, so no variable the agent set, such as `PATH`, `HOME`, or `LD_PRELOAD`, reaches it through `sudo`. scopedmail also runs `password_cmd` and `oauth2_token_cmd` with a fixed environment, whatever its own holds. Because of `env -i`, use `password_cmd` and not `password_env` in this setup.

   The wrapper pins the config. scopedmail refuses a global flag that appears twice, so even without the `--`, an agent that adds its own `--config` gets a usage error (exit code 2) and no command runs. The `--` goes further. scopedmail reads global flags only before it, so the agent cannot pass any of them, and `--account` too is left to `default_account`. Because `--config` is given, scopedmail ignores the `SCOPEDMAIL_CONFIG` environment variable. A `sudoers` rule that pins `scopedmail --config PATH *` has the same protection against a second `--config`, but the wrapper does not depend on how `sudo` matches the wildcard.

5. Let the agent run the wrapper, and only the wrapper, as the service user. Edit with `sudo visudo -f /etc/sudoers.d/scopedmail`:

   ```
   agent ALL=(scopedmail) NOPASSWD: /usr/local/bin/scopedmail-agent
   ```

6. The agent now runs commands like this:

   ```sh
   sudo -n -u scopedmail /usr/local/bin/scopedmail-agent mailboxes
   ```

What is left in this setup:

- **Mail content still leaves through `send`.** The agent can send any text it can read to an address in `send_to`. Keep `send_to` short, and leave `send` off unless you need it.
- **The agent can plant symlinks and hard links in `files_dir`.** scopedmail opens every path with `os.Root`, which refuses a symlink or a `..` that leads out of the directory. A symlink to another file inside the directory still works. scopedmail refuses any file with more than one hard link. Put `files_dir` on a file system that holds none of the service user's secrets, or keep `fs.protected_hardlinks=1` on Linux.
- **The audit log can lose its tail.** See [Pin the head hash](reference.md#pin-the-head-hash).
