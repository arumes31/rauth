# Screenshots

## Screenshots

Taken from a demo instance with example data.

**Login**: password plus TOTP, or a passkey via *Use Security Key*.

<img src="../assets/readme/screenshots/login.png" width="100%" alt="RAuth login page: username and password fields with a show-password button, an Access System button, a Use Security Key button for passkeys, a Lost your device link and an English or German switch, on a dark red background">

<details>
  <summary><b>Admin console and profile</b> (6 more images)</summary>

**Live Feed**: every forward-auth decision as it happens.

<img src="../assets/readme/screenshots/live-feed.png" width="100%" alt="Live Feed: table of recent forward-auth decisions with time, URL, processing node, source IP, country, an action badge (Allowed, Bypass, Login required or Blocked) with a repeat count, and the rule or reason">

**Public Access**: rules for what stays reachable without a login.

<img src="../assets/readme/screenshots/public-access.png" width="100%" alt="Public Access rules table: Public and Login required rules for hosts, wildcard subdomains and paths, each with its scope, note, history and last match; one rule has a 22:00 to 06:00 time window and one requires a passkey">

**IP Feeds**: blocklists that public rules can attach.

<img src="../assets/readme/screenshots/ip-feeds.png" width="100%" alt="IP Feeds page: form to add an HTTPS blocklist feed, and the default Eworx blocklist marked Ready with its entry count, refresh interval and the rules that use it">

**Users**: roles, second-factor status and sessions per account.

<img src="../assets/readme/screenshots/users.png" width="100%" alt="User directory: six demo accounts with role badges, two-factor status (Enabled or Not set up), passkey count, last seen, active sessions and edit, reset 2FA and delete actions">

**Audit Log**: searchable record of sign-ins and admin changes.

<img src="../assets/readme/screenshots/audit-log.png" width="100%" alt="Audit log: filters by user, event type and time, a Chain verified badge and a Copy CSV button above events such as Login success, Login failed and Admin bypass rule add, each with time, user and source IP">

**Profile**: each user's own security checklist and activity.

<img src="../assets/readme/screenshots/profile.png" width="100%" alt="User profile overview: account security rated Strong, 4 of 4, a checklist for password, TOTP, passkeys and recovery codes, and the user's recent security activity">

</details>
