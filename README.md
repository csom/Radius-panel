# RADIUS-panel

A self-hosted web control panel for **FreeRADIUS 3.x** with an SQL backend (`rlm_sql`). It reads and writes the standard FreeRADIUS tables directly, so it works alongside an existing installation without extra services or agents.

The whole application is a single Python file, `radius_panel.py`, using only the standard library (plus a database driver for MySQL/MariaDB or PostgreSQL). The user interface is available in English (default) and Swedish.

> **Status:** the panel has been tested against SQLite with the FreeRADIUS schema and against simulated NAS devices. The generated FreeRADIUS configuration, `install.sh` and the MySQL/PostgreSQL schemas have **not** been verified against a live FreeRADIUS server. Test in a lab or virtual machine before production use, and check with `freeradius -X`.

---

## Features

### Users and groups
- Create, edit, rename, copy, disable and delete users in `radcheck`, `radreply` and `radusergroup`
- Password types: `Cleartext-Password`, `NT-Password`, `SSHA2-512-Password`, `SSHA2-256-Password`, `SSHA-Password`, with hints about which EAP methods each type supports
- Free editing of check and reply attributes with validated operators and attribute suggestions
- Groups with their own check/reply attributes and member priorities
- Optional user information (name, e-mail, phone, department, comment) in a separate panel-only table, searchable from the user list
- Disabling a user adds `Auth-Type := Reject` and offers to disconnect active sessions

### Quick presets
One-click attribute sets for users and groups:
- VLAN assignment (`Tunnel-Type`, `Tunnel-Medium-Type`, `Tunnel-Private-Group-Id`)
- Cisco admin login (`priv-lvl=15`)
- Session timeout and idle timeout
- Static IP (`Framed-IP-Address`) and ACL (`Filter-Id`)
- Maximum simultaneous sessions (`Simultaneous-Use`)
- Account expiry (`Expiration`) and MAC lock (`Calling-Station-Id`)
- **iPSK / PPSK** for Cisco WLC/9800 (`Cisco-AVPair psk=`), Aruba (`Aruba-MPSK-Passphrase`), MikroTik (`Mikrotik-Wireless-PSK`) and generic hostapd-based APs such as OpenWrt and TP-Link Omada (`Tunnel-Password`)
- MAB helper that fills in username and password from a MAC address in the format your switch sends

### Default rule (catch all)
Uses FreeRADIUS `default_user_profile` to either:
- accept unknown MAB clients (`Service-Type == Call-Check`) and give them, for example, a guest or quarantine VLAN, or
- add default reply attributes to every accepted user

Disabled users are protected with `Fall-Through := No` so that the rule cannot override their reject.

### NAS clients
- Manage the `nas` table (`read_clients = yes`): IP address, network or hostname, shared secret, type and description
- CIDR entries are supported, which is useful for a whole access-point subnet
- Restart FreeRADIUS from the panel: a button in the header, and a dialog after every NAS change (FreeRADIUS reads NAS clients only at startup). The configuration is checked with `freeradius -XC` first, and the restart is skipped if the check fails. The header button is marked when NAS clients have changed since FreeRADIUS started

### Sessions and disconnect (CoA)
- Active and historical sessions from `radacct` with paging, time-range filters and search by user, MAC, IP or NAS
- **Disconnect** users from the panel using RFC 5176:
  - Disconnect-Request
  - Cisco CoA reauthenticate
  - Cisco CoA bounce-host-port
- Sends User-Name, Acct-Session-Id, NAS-IP-Address, NAS-Identifier, Calling-Station-Id, Framed-IP-Address, Event-Timestamp and Message-Authenticator
- Framed-IP-Address is dropped automatically if the NAS answers *401 Unsupported Attribute*, as hostapd-based access points do
- NAS-Identifier support for UniFi through an optional `nasidentifier` column in `radacct`
- "Mark as closed" for stale sessions that block `Simultaneous-Use`

### Logs and overview
- Dashboard with selectable time range (1 hour to 1 year): accepts/rejects over time, unique users, sessions, devices, traffic and average session length
- Top rejected and most active users
- Authentication log from `radpostauth` with paging and filters
- Unknown usernames in the logs are flagged and can be added with one click as a MAB user, MAB with iPSK, or a regular user
- Append-only audit log of every change made in the panel (passwords are never logged), downloadable from the UI

### Database and installation tools
On the database tab you choose what the installation should include. Everything below is generated from those choices and from the settings at the top of `radius_panel.py`.
- **SQL file** that creates an empty FreeRADIUS database for MySQL/MariaDB, PostgreSQL or SQLite, optionally with database user, grants and test data
- **`install.sh`** for Debian/Ubuntu (apt) or RHEL/Rocky/Alma (dnf), see [Automated installation](#automated-installation)
- **Step-by-step guide** that adapts to your choices:
  - installation and SQL module configuration
  - certificates for EAP-TLS and PEAP/TTLS, CRL checking and sending reply attributes out of the tunnel
  - Cisco and UniFi configuration
  - running the panel as a service, HTTPS with nginx, and testing
- Connection status with row counts per table

### Interface
- Light and dark theme, or follow the system setting
- Responsive layout for phones and tablets: tables become cards, dialogs open as bottom sheets, the save bar stays in view
- Live updates every 20 seconds, paused when the tab is hidden, a dialog is open or there are unsaved changes
- Unsaved-changes protection when navigating away from an editor

---

## Requirements

- Python 3.8 or newer
- FreeRADIUS 3.0 or 3.2 with `rlm_sql`
- One of:

| Database | FreeRADIUS package | Python driver |
|---|---|---|
| MySQL / MariaDB | `freeradius-mysql` | `pymysql` (Debian: `python3-pymysql`, RHEL: `python3-PyMySQL`) |
| PostgreSQL | `freeradius-postgresql` | `psycopg2` (`python3-psycopg2`) |
| SQLite | included on Debian, `freeradius-sqlite` on RHEL | built in |

On recent Debian/Ubuntu releases `pip install` is blocked for the system Python (PEP 668). Install the driver as a system package instead.

---

## Quick start

1. Edit the settings at the top of `radius_panel.py`. At minimum set the database connection, and set `ADMIN_PASSWORD` if the panel will be reachable from other hosts.
2. Run:
   ```bash
   python3 radius_panel.py
   ```
3. Open <http://127.0.0.1:8090>.

If you do not have a FreeRADIUS database yet, open the database tab (the database icon in the header), choose your options and download the SQL file or `install.sh`.

For a quick local test without a database server:
```python
DB_TYPE = "sqlite"
SQLITE_PATH = "radius.db"
SQLITE_CREATE_SCHEMA = True
```

---

## Configuration

All settings are plain Python variables at the top of `radius_panel.py`.

### Database

| Setting | Default | Description |
|---|---|---|
| `DB_TYPE` | `"mysql"` | `mysql` (also MariaDB), `postgresql` or `sqlite` |
| `DB_HOST` / `DB_PORT` | `127.0.0.1` / `3306` | Database server |
| `DB_NAME` / `DB_USER` / `DB_PASSWORD` | `radius` / `radius` / `radpass` | Same credentials as in `mods-available/sql` |
| `SQLITE_PATH` | `/etc/freeradius/3.0/sqlite/radius.db` | Used only with SQLite |
| `SQLITE_CREATE_SCHEMA` | `False` | Create the tables in the SQLite file if they are missing (for testing) |
| `TABLES` | standard names | Table names, if you changed them in `mods-available/sql`. Also includes the optional panel table `radpanel_userinfo` |

### Web server and login

| Setting | Default | Description |
|---|---|---|
| `LISTEN_HOST` / `LISTEN_PORT` | `127.0.0.1` / `8090` | Address the panel listens on |
| `ADMIN_USER` / `ADMIN_PASSWORD` | `admin` / empty | Empty password disables login. This is only allowed on `127.0.0.1`. The panel refuses to start on any other address without a password |
| `SESSION_HOURS` | `8` | Login session lifetime |
| `LANGUAGE` | `en` | Default panel language, `en` or `sv`. Each user can switch with the EN/SV button in the header (stored in the browser). Generated install.sh, SQL file and guide follow the selected language |
| `DEFAULT_PASSWORD_TYPE` | `Cleartext-Password` | Preselected password type for new users |
| `DEFAULT_NAS_TYPE` | `cisco` | Preselected type for new NAS clients |
| `AUDIT_LOG` | `radius_audit.log` | Append-only audit log file |

### Disconnect (CoA / RFC 5176)

| Setting | Default | Description |
|---|---|---|
| `COA_PORT` | `3799` | UDP port on the NAS |
| `COA_TIMEOUT` / `COA_RETRIES` | `3` / `1` | Seconds per attempt and number of retries |
| `COA_SECRETS` | `{}` | Secrets for NAS devices not in the `nas` table, e.g. `{"10.0.0.2": "secret"}` |
| `COA_DEFAULT_SECRET` | empty | Fallback secret |
| `COA_MESSAGE_AUTHENTICATOR` | `True` | Include Message-Authenticator (required by NAS firmware patched for BlastRADIUS) |
| `COA_SEND_FRAMED_IP` | `True` | Include Framed-IP-Address (removed automatically after a 401 response) |
| `COA_SEND_EVENT_TIMESTAMP` | `True` | Include Event-Timestamp |
| `COA_SEND_NAS_IDENTIFIER` | `True` | Include NAS-Identifier when it is known |
| `COA_NAS_IDENTIFIERS` | `{}` | NAS-IP to NAS-Identifier mapping, used when the `nasidentifier` column is missing |
| `COA_NAS_ID_FROM_SHORTNAME` | `False` | Use the `nas.shortname` as NAS-Identifier |

The shared secret is looked up in the `nas` table first (exact address or containing network), then in `COA_SECRETS`, then `COA_DEFAULT_SECRET`.

### Default rule

| Setting | Default | Description |
|---|---|---|
| `DEFAULT_PROFILE` | `DEFAULT` | Must match `default_user_profile` in `mods-available/sql` |
| `DEFAULT_PROFILE_GROUP` | `standardregel` | Group that holds the rule's attributes |

### Paths for the guide and `install.sh`

| Setting | Default | Description |
|---|---|---|
| `FR_CONF_DIR` | `/etc/freeradius/3.0` | `/etc/raddb` on RHEL |
| `FR_SERVICE` / `FR_GROUP` | `freeradius` / `freerad` | `radiusd` / `radiusd` on RHEL |
| `EAP_CA_FILE` | `$FR_CONF_DIR/certs/ca.pem` | CA that issued the client certificates (root + intermediates) |
| `EAP_SERVER_CERT` / `EAP_SERVER_KEY` | `$FR_CONF_DIR/certs/server.pem` / `server.key` | Server certificate followed by intermediate CAs, and its key |
| `EAP_CRL_DIR` | empty | Directory with CA certificates and CRLs for `check_crl` |
| `EAP_SERVER_NAME` | empty | DNS name in the server certificate SAN, shown in client-profile examples |
| `EAP_TTLS_CERT` / `EAP_TTLS_KEY` | empty | Separate server certificate for PEAP/TTLS |
| `FR_RESTART_COMMAND` | `sudo -n systemctl restart $FR_SERVICE` | Command for the restart button. Empty list hides the button. `sudo -n` is skipped when the panel runs as root |
| `FR_CHECK_COMMAND` | `sudo -n $FR_SERVICE -XC` | Configuration check before restarting. Empty list skips the check |

The guide and `install.sh` derive RHEL or Debian paths automatically from the operating system you select on the database tab.

---

## Automated installation

The database tab generates an `install.sh` for the options you select. Place the files like this and run `sudo bash install.sh`:

```
install.sh
radius_panel.py          optional, installed as a systemd service
certs/server.pem         server certificate + intermediate CA (for EAP)
certs/server.key         server private key
certs/ca.pem             CA certificate(s)
certs/crl/*.pem          CA certificates and CRLs (if CRL checking is selected)
certs/panel.pem          certificate and key for the panel's HTTPS (if HTTPS is selected)
certs/panel.key
```

The script:
1. Checks that the operating system matches the generated script
2. Installs FreeRADIUS, the SQL driver, the database server and the Python driver
3. Backs up the whole FreeRADIUS configuration directory
4. Creates the database from the embedded SQL file
5. Writes `mods-available/sql`, and `mods-available/eap` if certificates are provided
6. Applies the selected changes to `sites-available/default` and `inner-tunnel`, marked with `RADIUS-panel`
7. Configures the firewall, the cleanup job, the panel service and nginx, as selected
8. Validates the configuration with `freeradius -XC` (`radiusd -XC` on RHEL), and stops with restore instructions if it fails
9. Restarts FreeRADIUS and runs `radtest` if test data was selected

It is safe to run more than once. Anything it could not do automatically is listed under "Att kontrollera" ("To check") at the end.

---

## FreeRADIUS integration notes

### SQL module
`mods-available/sql` must use `driver = "rlm_sql_${dialect}"`. The stock value `rlm_sql_null` starts without errors but never reads or writes the database. On Debian, the `tls { … }` block inside `mysql { … }` points to certificate files that do not exist and may prevent connections, so comment it out if FreeRADIUS cannot reach MariaDB.

### EAP-TLS and SQL attributes
The `eap` module returns early from `authorize`, so SQL is never consulted for EAP-TLS in the default configuration. The guide and `install.sh` add the following to `post-auth` in `sites-available/default`:

```
if (&EAP-Type == TLS) {
    sql.authorize
    if (notfound) {
        reject
    }
    elsif (&control:Auth-Type == Reject) {
        reject
    }
}
```

This is the least verified part of the configuration. Confirm with `freeradius -X` that the VLAN attributes appear in the Access-Accept.

### PEAP/TTLS reply attributes
Reply attributes from `inner-tunnel` are copied to the outer reply via `outer.session-state`. To enable it, change `if (0)` to `if (1)` in `inner-tunnel` post-auth. `use_tunneled_reply` is deprecated in 3.0 and removed in 3.2.

### NAS-Identifier for UniFi
UniFi requires NAS-Identifier in Disconnect-Requests. Add the column and let FreeRADIUS fill it in during accounting:

```sql
ALTER TABLE radacct ADD COLUMN nasidentifier varchar(64) NOT NULL default '' AFTER nasipaddress;  -- MySQL
```

```
# sites-available/default, end of the accounting section
if (&NAS-Identifier && (&Acct-Status-Type == Start || &Acct-Status-Type == Interim-Update)) {
    update control {
        &Tmp-String-9 := "%{sql:UPDATE radacct SET nasidentifier = '%{NAS-Identifier}' WHERE acctuniqueid = '%{Acct-Unique-Session-Id}'}"
    }
}
```

The panel detects the column automatically. New databases created from the generated SQL file include it when the option is selected.

### CoA on the NAS
The panel sends disconnect packets itself, from the host it runs on. The NAS must accept that address as a CoA client:
- Cisco: `aaa server radius dynamic-author` with a `client` line for the panel's IP
- Firewalls in between must allow UDP 3799

UniFi and other hostapd-based APs only support Disconnect, not the Cisco CoA modes.

---

## Security notes

- Set `ADMIN_PASSWORD` whenever the panel is reachable from anywhere other than localhost, including behind a reverse proxy
- Put the panel behind HTTPS (the guide includes an nginx example) and restrict access to an admin network
- `radius_panel.py` contains the database password and the admin password; keep it at mode `640`
- Write requests require an `X-Requested-With` header and the session cookie is `HttpOnly` and `SameSite=Strict`
- `Cleartext-Password` and iPSK keys are stored readable in the database, as FreeRADIUS and the NAS require
- The stock FreeRADIUS post-auth query stores PAP passwords in `radpostauth`. The "do not store passwords" option removes this
- Passwords are never written to the audit log
- The restart button runs through sudo. `install.sh` (systemd service option) adds `/etc/sudoers.d/radius-panel`, which allows the `radpanel` user exactly two commands: `systemctl restart <service>` and `<service> -XC`. If the rule is missing, the panel shows the line to add

---

## Limitations

- NAS changes in the `nas` table take effect only after FreeRADIUS is restarted (`read_clients` is read at startup)
- Sessions and disconnect require RADIUS accounting to be enabled on the NAS
- "Mark as closed" only updates `radacct`; use Disconnect to actually remove a client from the network
- Changes made directly in the database are not recorded in the audit log
- The generated configuration targets FreeRADIUS 3.x; version 4 uses a different configuration format

---

## Project layout

```
radius_panel.py    the complete application: settings, backend, API and embedded web UI
README.md          this file
```

Files created at runtime:

```
radius_audit.log   audit log (path set by AUDIT_LOG)
```
