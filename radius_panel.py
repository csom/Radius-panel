#!/usr/bin/env python3
"""RADIUS-panel – web control panel for FreeRADIUS with an SQL backend (rlm_sql).

Run:      python3 radius_panel.py      ->  http://127.0.0.1:8090
Requires: python3 (3.8 or newer) and a database driver:
  MySQL/MariaDB:  pip install pymysql
  PostgreSQL:     pip install psycopg2-binary
  SQLite:         included with Python
Edit the settings below before starting."""

# ════════════════════════════════════ SETTINGS ═════════════════════════════════════

# Database – the same one FreeRADIUS uses (mods-available/sql)
DB_TYPE     = "mysql"          # "mysql" (also MariaDB), "postgresql" or "sqlite"
DB_HOST     = "127.0.0.1"
DB_PORT     = 3306             # 3306 for MySQL/MariaDB, 5432 for PostgreSQL
DB_NAME     = "radius"
DB_USER     = "radius"
DB_PASSWORD = "radpass"
SQLITE_PATH = "/etc/freeradius/3.0/sqlite/radius.db"   # only used when DB_TYPE = "sqlite"
SQLITE_CREATE_SCHEMA = False   # True = create the FreeRADIUS tables in the SQLite file if missing (for testing)

# Table names – only change these if you renamed them in mods-available/sql (authcheck_table etc.)
TABLES = {
    "radcheck": "radcheck", "radreply": "radreply",
    "radgroupcheck": "radgroupcheck", "radgroupreply": "radgroupreply",
    "radusergroup": "radusergroup", "radacct": "radacct",
    "radpostauth": "radpostauth", "nas": "nas",
    "userinfo": "radpanel_userinfo",          # the panel's own table for name, e-mail etc. (optional)
}

# Web server
LISTEN_HOST = "127.0.0.1"      # "0.0.0.0" to reach the panel from other hosts (requires ADMIN_PASSWORD)
LISTEN_PORT = 8090

# Panel login. Empty password = no login (only allowed on 127.0.0.1).
ADMIN_USER     = "admin"
ADMIN_PASSWORD = ""
SESSION_HOURS  = 8

# Panel language: "en" (English) or "sv" (Swedish). Each user can switch in the panel header.
LANGUAGE = "en"

# Form defaults
DEFAULT_PASSWORD_TYPE = "Cleartext-Password"   # Cleartext-Password, NT-Password, SSHA2-512-Password, SSHA2-256-Password, SSHA-Password
DEFAULT_NAS_TYPE      = "cisco"

# Disconnecting active sessions (CoA / Disconnect-Request per RFC 5176)
COA_PORT     = 3799            # Cisco and most others use 3799 (some older devices 1700)
COA_TIMEOUT  = 3               # seconds per attempt
COA_RETRIES  = 1               # number of retries
COA_SECRETS  = {}              # NAS devices not in the nas table, e.g. {"10.0.0.2": "secret"}
COA_DEFAULT_SECRET = ""        # used if the NAS is neither in the nas table nor in COA_SECRETS
COA_MESSAGE_AUTHENTICATOR = True   # send Message-Authenticator (required by newer NAS devices after BlastRADIUS)
COA_SEND_FRAMED_IP       = True    # send Framed-IP-Address; dropped automatically if the NAS answers 401 (e.g. UniFi/hostapd)
COA_SEND_EVENT_TIMESTAMP = True    # send Event-Timestamp (replay protection, required by some hostapd-based APs)
COA_SEND_NAS_IDENTIFIER  = True    # send NAS-Identifier when known (required by UniFi)
COA_NAS_IDENTIFIERS      = {}      # NAS IP -> NAS-Identifier if the radacct.nasidentifier column is missing, e.g. {"10.0.0.21": "U7-Pro-Office"}
COA_NAS_ID_FROM_SHORTNAME = False  # True = use the short name in the nas table as NAS-Identifier (only if they are identical)

# Default rule (catch-all). Must match default_user_profile in mods-available/sql.
DEFAULT_PROFILE       = "DEFAULT"        # profile user that every request is linked to
DEFAULT_PROFILE_GROUP = "standardregel"  # the group that holds the default rule's attributes

# FreeRADIUS paths for the guide on the Database tab (EAP-TLS, PEAP/TTLS and certificates)
FR_CONF_DIR     = "/etc/freeradius/3.0"        # RHEL/Rocky: "/etc/raddb"
FR_SERVICE      = "freeradius"                 # service and binary; RHEL/Rocky: "radiusd"
FR_GROUP        = "freerad"                    # the group FreeRADIUS runs as; RHEL/Rocky: "radiusd"
EAP_CA_FILE     = FR_CONF_DIR + "/certs/ca.pem"       # CA that issued the client certificates (root + intermediate)
EAP_SERVER_CERT = FR_CONF_DIR + "/certs/server.pem"   # server certificate followed by intermediate CA
EAP_SERVER_KEY  = FR_CONF_DIR + "/certs/server.key"   # the server's private key
EAP_CRL_DIR     = ""                                  # e.g. FR_CONF_DIR + "/certs/crl" to check revoked certificates
EAP_SERVER_NAME = ""                                  # the DNS name in the server certificate SAN, e.g. "radius.example.com" (for the client profile)
EAP_TTLS_CERT   = ""                                  # separate server certificate for TTLS/PEAP, e.g. FR_CONF_DIR + "/certs/ttls.pem" (empty = same as above)
EAP_TTLS_KEY    = ""                                  # the key for EAP_TTLS_CERT

# Restarting FreeRADIUS from the panel (header button and the dialog after NAS changes).
# The panel user needs permission: install.sh adds a sudoers rule for the radpanel user (see the guide).
# When the panel itself runs as root, the "sudo -n" prefix is skipped. Empty list = no restart button.
FR_RESTART_COMMAND = ["sudo", "-n", "systemctl", "restart", FR_SERVICE]
FR_CHECK_COMMAND   = ["sudo", "-n", FR_SERVICE, "-XC"]   # config check before restarting; empty list = no check

# Audit log (append-only)
AUDIT_LOG = "radius_audit.log"

# ═════════════════════════════════ END OF SETTINGS ═════════════════════════════════════

import base64, decimal, hashlib, hmac, http.cookies, http.server, ipaddress, json, os, re
import secrets, shutil, struct, subprocess, sys, threading, time, urllib.parse
from datetime import date, datetime, timedelta

T = dict(TABLES)
for _k, _v in T.items():
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,63}", _v):
        sys.exit(f"Invalid table name for {_k}: {_v!r}")

DBT = DB_TYPE.lower()
if DBT in ("mariadb",): DBT = "mysql"
if DBT in ("postgres", "pgsql", "pg"): DBT = "postgresql"


def _load_driver():
    if DBT == "sqlite":
        import sqlite3
        return sqlite3
    if DBT == "mysql":
        try:
            import pymysql
            return pymysql
        except ImportError:
            try:
                import MySQLdb
                return MySQLdb
            except ImportError:
                sys.exit("No MySQL driver found. Install with:  pip install pymysql")
    if DBT == "postgresql":
        try:
            import psycopg2
            return psycopg2
        except ImportError:
            sys.exit("No PostgreSQL driver found. Install with:  pip install psycopg2-binary")
    sys.exit(f"Unknown DB_TYPE {DB_TYPE!r}. Use mysql, postgresql or sqlite.")


DRV = _load_driver()
PH = "?" if DBT == "sqlite" else "%s"


class UserError(Exception):
    """Error shown to the user (400)."""


# ─────────────────────────────── Language (English / Swedish) ───────────────────────────────
# The panel's source texts are Swedish. When the language is English, the browser translates the UI with
# TR_EN and TR_PAT, and the server translates error messages, the guide, install.sh and the SQL file.

TR_EN = {
    # Navigation and general
    "Översikt": "Overview", "Användare": "Users", "Grupper": "Groups", "NAS-klienter": "NAS clients", "Sessioner": "Sessions",
    "Autentiseringar": "Authentications", "Granskningslogg": "Audit log", "Sektioner": "Sections", "Uppdatera": "Refresh",
    "Tema": "Theme", "Följ systemet": "Follow system", "Ljust": "Light", "Mörkt": "Dark", "följ systemet": "follow system",
    "ljust": "light", "mörkt": "dark", "Logga ut": "Log out", "Logga in": "Log in", "Användarnamn": "Username", "Lösenord": "Password",
    "Logga in för att fortsätta.": "Log in to continue.", "Databas och SQL-schema": "Database and SQL schema", "Databas": "Database",
    "Hämtar…": "Loading…", "Spara": "Save", "Avbryt": "Cancel", "Ta bort": "Delete", "Kopiera": "Copy", "Stäng": "Close",
    "Skicka": "Send", "Lägg till": "Add", "Ändra": "Edit", "Visa alla": "Show all", "Fäll ihop alla": "Collapse all",
    "visa": "show", "dölj": "hide", "Klar": "Done", "Inga träffar.": "No matches.", "Generera": "Generate", "Ladda ner": "Download",
    "Kunde inte hämta data.": "Could not load data.", "Kunde inte nå servern.": "Could not reach the server.",
    "Kunde inte nå servern:": "Could not reach the server:", "Ogiltigt svar från servern.": "Invalid response from the server.",
    "Inloggning krävs.": "Login required.", "Osparade ändringar": "Unsaved changes", "Lämna utan att spara": "Leave without saving",
    "Du har ändringar som inte är sparade. Vill du lämna dem?": "You have unsaved changes. Do you want to discard them?",
    "Kunde inte kopiera. Markera texten och kopiera manuellt.": "Could not copy. Select the text and copy it manually.",
    "Kopierat.": "Copied.", "Skriv": "Type", "för att bekräfta": "to confirm", "(valfritt)": "(optional)", "eller": "or", "och": "and",
    "Live-uppdatering": "Live updates", "Live-uppdatering på (var 20:e sekund). Klicka för att stänga av.": "Live updates on (every 20 seconds). Click to turn off.",
    "Live-uppdatering av. Klicka för att slå på.": "Live updates off. Click to turn on.", "Visa/dölj": "Show/hide",
    "‹ Användare": "‹ Users", "‹ Grupper": "‹ Groups", "Sidor": "Pages", "Föregående sida": "Previous page", "Nästa sida": "Next page",
    "Period": "Period", "Per sida": "Per page", "Allt": "All time", "1 timme": "1 hour", "24 timmar": "24 hours", "7 dagar": "7 days",
    "30 dagar": "30 days", "90 dagar": "90 days", "1 år": "1 year", "1 timme ": "1 hour", "nyss": "just now", "aldrig": "never",
    "Språk": "Language", "Language": "Language", "lokal": "local",
    # Overview
    "Spärrade konton": "Disabled accounts", "Aktiva sessioner nu": "Active sessions now", "Tidsintervall": "Time range",
    "Godkända": "Accepted", "Nekade": "Rejected", "Andel godkända": "Acceptance rate", "Unika användare inloggade": "Unique users logged in",
    "Sessioner startade": "Sessions started", "Unika enheter (MAC)": "Unique devices (MAC)", "Snittlängd per session": "Average session length",
    "Visa tabell": "Show table", "Visa diagram": "Show chart", "Flest nekade": "Most rejected", "Mest aktiva": "Most active",
    "Inga nekade försök.": "No rejected attempts.", "Inga godkända inloggningar.": "No accepted logins.",
    "Senaste autentiseringarna": "Latest authentications", "Tid": "Time", "Resultat": "Result", "Godkänd": "Accepted", "Nekad": "Rejected",
    "Inga autentiseringar loggade än.": "No authentications logged yet.", "radpostauth används inte.": "radpostauth is not used.",
    "Tabellen radpostauth används inte (post-auth med sql är avstängt).": "The radpostauth table is not used (post-auth with sql is disabled).",
    "Inga försök i perioden.": "No attempts in this period.", "Perioder utan försök visas inte.": "Periods without attempts are not shown.",
    "Godkända och nekade autentiseringar per period. Tabellvy finns via knappen Visa tabell.": "Accepted and rejected authentications per period. A table view is available with the Show table button.",
    "Okänd användare – klicka för att lägga till": "Unknown user – click to add", "Lägg till som användare": "Add as user",
    # User list
    "Ny användare": "New user", "Sök användare, namn eller grupp": "Search users, names or groups", "Sök användare": "Search users",
    "Alla": "All", "Online": "Online", "Spärrade": "Disabled", "Utan lösenord": "No password", "Inga användare än.": "No users yet.",
    "Spärrad": "Disabled", "inget lösenord": "no password", "klartext": "cleartext", "NT-hash": "NT hash",
    "Välj en användare i listan eller skapa en ny.": "Select a user in the list or create a new one.",
    # User editor
    "Aktiv": "Active", "Status": "Status", "Aktiverad": "Enabled", "Spärrad lägger till": "Disabled adds",
    "Ingen grupp": "No group", "Ingen grupp.": "No group.", "Lösenordstyp": "Password type", "Nytt lösenord": "New password",
    "Lämna tomt för att behålla nuvarande": "Leave empty to keep the current one", "Generera lösenord": "Generate password",
    "Nuvarande:": "Current:", "ta bort lösenordet": "remove the password",
    "Användaren har inget lösenord. Det är normalt för MAB eller certifikatbaserad EAP-TLS.": "The user has no password. This is normal for MAB or certificate-based EAP-TLS.",
    "t.ex. anna.s eller aabbccddeeff": "e.g. anna.s or aabbccddeeff", "För MAB används MAC-adressen som namn.": "For MAB the MAC address is used as the name.",
    "Fyll i från MAC…": "Fill in from MAC…", "Användarinformation": "User information", "Namn": "Name", "E-post": "E-mail",
    "Telefon": "Phone", "Avdelning": "Department", "Kommentar": "Comment", "Lägg till grupp (befintlig eller ny)": "Add group (existing or new)",
    "Gruppattribut som också gäller:": "Group attributes that also apply:", "Snabbval": "Quick presets",
    "Svarsattribut": "Reply attributes", "Kontrollattribut": "Check attributes", "Attribut": "Attribute", "Op": "Op", "Värde": "Value",
    "Operator": "Operator", "Inga attribut.": "No attributes.", "Lägg till rad": "Add row", "Ta bort rad": "Remove row",
    "Skickas till NAS:en i Access-Accept, till exempel VLAN, ACL, sessionstid eller behörighetsnivå.": "Sent to the NAS in Access-Accept, for example VLAN, ACL, session time or privilege level.",
    "Villkor som måste vara uppfyllda för inloggning, till exempel MAC-låsning, utgångsdatum eller max antal sessioner.": "Conditions that must be met to log in, for example MAC lock, expiry date or maximum number of sessions.",
    "Skapa användare": "Create user", "Spara ändringar": "Save changes", "Kopiera som ny": "Copy as new", "Ta bort användare": "Delete user",
    "Avautentisera": "Disconnect", "Prioritet (lägst först)": "Priority (lowest first)", "Prioritet": "Priority",
    "Ange ett användarnamn.": "Enter a username.",
    "Användaren har inget lösenord. Klicka Skapa igen om det är meningen (t.ex. EAP-TLS).": "The user has no password. Click Create again if this is intended (e.g. EAP-TLS).",
    "Användaren skapades.": "The user was created.", "Ändringarna sparades.": "Changes saved.", "Användaren togs bort.": "The user was deleted.",
    "Användaren är redan med i gruppen.": "The user is already in the group.", "Lösenordet genererades och kopierades.": "Password generated and copied.",
    "Lösenordet genererades.": "Password generated.", "Alla rader för": "All rows for",
    "i radcheck, radreply och radusergroup tas bort. Historik i radacct och radpostauth finns kvar.": "in radcheck, radreply and radusergroup are deleted. History in radacct and radpostauth is kept.",
    "Avautentisera?": "Disconnect?", "Avautentisera…": "Disconnect…",
    "Fungerar med alla metoder (PAP, CHAP, MS-CHAPv2, PEAP, EAP-TTLS). Sparas läsbart i databasen.": "Works with all methods (PAP, CHAP, MS-CHAPv2, PEAP, EAP-TTLS). Stored readable in the database.",
    "Fungerar med PAP, MS-CHAPv2 och PEAP. Inte med CHAP.": "Works with PAP, MS-CHAPv2 and PEAP. Not with CHAP.",
    "Saltad SHA-512. Fungerar bara med PAP (t.ex. EAP-TTLS/PAP eller enhetsinloggning), inte PEAP/MS-CHAPv2.": "Salted SHA-512. Works only with PAP (e.g. EAP-TTLS/PAP or device login), not PEAP/MS-CHAPv2.",
    "Saltad SHA-256. Fungerar bara med PAP, inte PEAP/MS-CHAPv2.": "Salted SHA-256. Works only with PAP, not PEAP/MS-CHAPv2.",
    "Saltad SHA-1. Fungerar bara med PAP, inte PEAP/MS-CHAPv2.": "Salted SHA-1. Works only with PAP, not PEAP/MS-CHAPv2.",
    "Sessionstid": "Session timeout", "Inaktivitetstid": "Idle timeout", "Fast IP": "Static IP", "ACL (Filter-Id)": "ACL (Filter-Id)",
    "Max samtidiga": "Max simultaneous", "Utgångsdatum": "Expiry date", "Lås till MAC": "Lock to MAC", "Cisco admin (priv 15)": "Cisco admin (priv 15)",
    "VLAN-ID": "VLAN ID", "Sekunder": "Seconds", "28800 = 8 timmar, 86400 = 1 dygn.": "28800 = 8 hours, 86400 = 1 day.",
    "IPv4-adress": "IPv4 address", "Filternamn": "Filter name", "Antal samtidiga sessioner": "Number of simultaneous sessions",
    "Kräver att session-sektionen i FreeRADIUS använder sql.": "Requires the session section in FreeRADIUS to use sql.",
    "Konto upphör": "Account expires", "MAC-adress": "MAC address", "Tillverkare": "Vendor", "Nyckel (PSK)": "Key (PSK)", "Format": "Format",
    "Generisk (Tunnel-Password)": "Generic (Tunnel-Password)",
    "Wifi-lösenordet klienten ska använda. Det sparas läsbart i radreply eftersom WLC:n behöver det.": "The Wi-Fi password the client should use. It is stored readable in radreply because the WLC needs it.",
    "Gäller bara Cisco. Hex kräver exakt 64 hexsiffror. Generisk (Tunnel-Password) fungerar med hostapd-baserade AP:er som OpenWrt och TP-Link Omada.": "Applies to Cisco only. Hex requires exactly 64 hex digits. Generic (Tunnel-Password) works with hostapd-based APs such as OpenWrt and TP-Link Omada.",
    "Ger klienten en egen wifi-nyckel. Används oftast med MAB, där användarnamnet är klientens MAC-adress. SSID:n behöver MAC-filtrering och AAA override.": "Gives the client its own Wi-Fi key. Usually used with MAB, where the username is the client's MAC address. The SSID needs MAC filtering and AAA override.",
    "Ange ett VLAN-nummer (1–4094).": "Enter a VLAN number (1–4094).", "Ange antal sekunder.": "Enter a number of seconds.",
    "Ange en giltig IPv4-adress.": "Enter a valid IPv4 address.", "Ange ett heltal.": "Enter a whole number.", "Välj ett datum.": "Choose a date.",
    "Ange en MAC-adress med 12 hexsiffror.": "Enter a MAC address with 12 hex digits.",
    "En hex-nyckel ska vara exakt 64 hexsiffror.": "A hex key must be exactly 64 hex digits.",
    "Nyckeln ska vara 8–63 tecken (vanliga ASCII-tecken, inga å/ä/ö).": "The key must be 8–63 characters (plain ASCII, no å/ä/ö).",
    "MAB-användare": "MAB user", "Fyll i": "Fill in",
    "Namn och lösenord sätts till MAC-adressen i klartext, vilket är vad Cisco-switchar skickar vid MAB.": "Name and password are set to the MAC address in cleartext, which is what Cisco switches send for MAB.",
    "Cisco MAB skickar som standard aabbccddeeff (mab request format attribute 1 ändrar det).": "Cisco MAB sends aabbccddeeff by default (mab request format attribute 1 changes it).",
    "Medlem i": "Member of",
    # Unknown users
    "Namn markerade": "Names marked", "finns inte i databasen. Klicka på namnet eller flaggan för att lägga till dem.": "do not exist in the database. Click the name or the flag to add them.",
    "Namnet finns inte i databasen men har försökt logga in.": "The name does not exist in the database but has tried to log in.",
    "Namnet finns inte i databasen men har försökt logga in. Det ser ut som en MAC-adress.": "The name does not exist in the database but has tried to log in. It looks like a MAC address.",
    "Namn och lösenord sätts till namnet i klartext, som en switch skickar vid MAB.": "Name and password are set to the name in cleartext, as a switch sends for MAB.",
    "MAB med iPSK": "MAB with iPSK", "Som MAB, plus en egen wifi-nyckel (iPSK) i svarsattributen.": "Like MAB, plus a personal Wi-Fi key (iPSK) in the reply attributes.",
    "Vanlig användare": "Regular user", "Öppnar formuläret med namnet ifyllt så att du kan välja lösenord och attribut.": "Opens the form with the name filled in so you can choose password and attributes.",
    "Grupp": "Group", "t.ex. skrivare": "e.g. printers", "Öppna formulär": "Open form",
    "Wifi-lösenordet för klienten. Format hex gäller bara Cisco. Generisk (Tunnel-Password) fungerar med hostapd-baserade AP:er som OpenWrt och TP-Link Omada.": "The Wi-Fi password for the client. Hex format applies to Cisco only. Generic (Tunnel-Password) works with hostapd-based APs such as OpenWrt and TP-Link Omada.",
    "MAB-användare med iPSK": "MAB user with iPSK",
    # Groups and default rule
    "Ny grupp": "New group", "Sök grupp": "Search groups", "Inga grupper än.": "No groups yet.", "Gruppnamn": "Group name",
    "t.ex. anstallda-vlan20": "e.g. staff-vlan20", "Medlemmar": "Members", "Inga medlemmar.": "No members.", "Lägg till användare": "Add user",
    "Siffran är användarens prioritet för gruppen. Klicka på ett namn för att öppna användaren.": "The number is the user's priority for the group. Click a name to open the user.",
    "Skapa grupp": "Create group", "Ta bort grupp": "Delete group", "Gruppen skapades.": "The group was created.", "Gruppen togs bort.": "The group was deleted.",
    "Ange ett gruppnamn.": "Enter a group name.", "Användaren är redan medlem.": "The user is already a member.",
    "Välj en grupp i listan eller skapa en ny.": "Select a group in the list or create a new one.",
    "Attribut på en grupp gäller alla medlemmar. Användarens egna attribut läses först. Grupper med lägre prioritet läses före grupper med högre.": "Attributes on a group apply to all members. The user's own attributes are read first. Groups with lower priority are read before groups with higher priority.",
    "Gruppens attribut tas bort och": "The group's attributes are deleted and", "användare lämnar gruppen. Användarna i sig finns kvar.": "users leave the group. The users themselves are kept.",
    "Gruppens attribut tas bort. Användarna i sig finns kvar.": "The group's attributes are deleted. The users themselves are kept.",
    "Standardregel": "Default rule", "catch all": "catch all", "Catch all": "Catch all", "avstängd": "off", "På": "On", "Av": "Off",
    "släpper in okända MAB-klienter": "accepts unknown MAB clients", "standardattribut": "default attributes",
    "Catch all för anrop som inga andra regler täcker. Byggs med FreeRADIUS-profilen": "Catch-all for requests no other rule covers. Built with the FreeRADIUS profile",
    "och gruppen": "and the group", "Kräver": "Requires", "i mods-available/sql, sedan omstart av FreeRADIUS.": "in mods-available/sql, then a FreeRADIUS restart.",
    "Kopiera raden": "Copy the lines", "Ordning vid inloggning": "Order at login", "Användarens egna attribut": "The user's own attributes",
    "Användarens grupper": "The user's groups", "Standardregeln": "The default rule", "Vad ska regeln göra?": "What should the rule do?",
    "Släpp in okända MAB-klienter": "Accept unknown MAB clients", "Endast standardattribut": "Default attributes only",
    "Enheter som inte finns i databasen och autentiseras med MAB (Service-Type = Call-Check) godkänns och får svarsattributen nedan, till exempel ett gäst- eller karantän-VLAN. 802.1X-inloggningar och spärrade användare påverkas inte.": "Devices not in the database that authenticate with MAB (Service-Type = Call-Check) are accepted and get the reply attributes below, for example a guest or quarantine VLAN. 802.1X logins and disabled users are not affected.",
    "Ingen släpps in som annars nekas. Svarsattributen nedan läggs till för alla godkända användare som inte redan har dem, till exempel Acct-Interim-Interval eller Session-Timeout.": "Nobody who would otherwise be rejected is let in. The reply attributes below are added for every accepted user who does not already have them, for example Acct-Interim-Interval or Session-Timeout.",
    "Använd": "Use", "så att användarens och gruppernas egna värden vinner.": "so that the user's and the groups' own values win.", "skriver över dem.": "overwrites them.",
    "Extra villkor": "Extra conditions", "Valfritt. Regeln gäller bara när alla villkor stämmer, till exempel": "Optional. The rule applies only when all conditions match, for example",
    "Spara standardregel": "Save default rule", "Inga svarsattribut": "No reply attributes",
    "Okända MAB-klienter släpps då in utan VLAN eller andra begränsningar, alltså i switchportens standard-VLAN. Vill du spara ändå?": "Unknown MAB clients will then be let in without a VLAN or other restrictions, i.e. in the switch port's default VLAN. Save anyway?",
    "Spara ändå": "Save anyway", "Standardregeln är på.": "The default rule is on.", "Standardregeln är avstängd.": "The default rule is off.",
    "Raderna kopierades.": "The lines were copied.",
    # NAS
    "Ny NAS-klient": "New NAS client", "Ändra NAS-klient": "Edit NAS client", "Adress": "Address", "Kortnamn": "Short name", "Typ": "Type",
    "Hemlighet": "Secret", "Beskrivning": "Description", "FreeRADIUS läser tabellen": "FreeRADIUS reads the table",
    "bara om": "only if", "i mods-available/sql, och bara vid start. Starta om FreeRADIUS efter ändringar (": "in mods-available/sql, and only at startup. Restart FreeRADIUS after changes (",
    "Inga NAS-klienter i databasen. Klienter i clients.conf visas inte här.": "No NAS clients in the database. Clients in clients.conf are not shown here.",
    "IP-adress eller nät": "IP address or network", "10.0.0.2 eller 10.0.0.0/24": "10.0.0.2 or 10.0.0.0/24", "Portar": "Ports",
    "Delad hemlighet": "Shared secret", "Samma värde som": "Same value as", "på switchen.": "on the switch.", "Virtuell server": "Virtual server",
    "Ta bort NAS-klient": "Delete NAS client", "NAS-klienten togs bort.": "The NAS client was deleted.",
    "NAS-klienten sparades. Starta om FreeRADIUS.": "The NAS client was saved. Restart FreeRADIUS.",
    "NAS-klienten lades till. Starta om FreeRADIUS.": "The NAS client was added. Restart FreeRADIUS.",
    # Sessions
    "Aktiva": "Active", "Användare, MAC, IP eller NAS": "User, MAC, IP or NAS", "Sök sessioner": "Search sessions",
    "NAS / port": "NAS / port", "IP / MAC": "IP / MAC", "Start": "Start", "Ner / upp": "Down / up", "Avslutad": "Ended",
    "Markera avslutad": "Mark as closed", "Markera som avslutad": "Mark as closed",
    "Markera som avslutad i databasen utan att kontakta NAS:en": "Mark as closed in the database without contacting the NAS",
    "Inga aktiva sessioner.": "No active sessions.", "Inga sessioner i perioden.": "No sessions in this period.",
    "Kontrollera att accounting använder sql.": "Check that accounting uses sql.", "Aktiva sessioner visas oavsett period": "Active sessions are shown regardless of period",
    "Sessionen markerades som avslutad.": "The session was marked as closed.", "radacct används kanske inte.": "radacct may not be in use.",
    "Sessionen markeras som avslutad i radacct (Admin-Reset) utan att NAS:en kontaktas. Klienten kopplas": "The session is marked as closed in radacct (Admin-Reset) without contacting the NAS. The client is",
    "inte": "not",
    "bort, men sessionen räknas inte längre mot Simultaneous-Use. Använd det för sessioner som hängt sig. Vill du koppla bort klienten, välj Avautentisera i stället.": "disconnected, but the session no longer counts towards Simultaneous-Use. Use it for stale sessions. To disconnect the client, choose Disconnect instead.",
    "Inga aktiva sessioner att avautentisera.": "No active sessions to disconnect.", "Skickas till NAS:en": "Sent to the NAS", "Skickas till NAS:erna": "Sent to the NAS devices",
    "Koppla bort": "Disconnect", "Återautentisera (Cisco)": "Reauthenticate (Cisco)", "Studsa porten (Cisco)": "Bounce the port (Cisco)",
    "Disconnect-Request (RFC 5176). Sessionen avslutas och klienten måste autentisera igen. Fungerar med de flesta NAS:er.": "Disconnect-Request (RFC 5176). The session ends and the client must authenticate again. Works with most NAS devices.",
    "CoA reauthenticate. Porten är kvar uppe medan klienten autentiseras om och får nya attribut, till exempel nytt VLAN.": "CoA reauthenticate. The port stays up while the client re-authenticates and gets new attributes, for example a new VLAN.",
    "CoA bounce-host-port. Porten tas ner och upp så att klienten hämtar ny DHCP-adress. Bara trådbundna portar.": "CoA bounce-host-port. The port goes down and up so the client gets a new DHCP address. Wired ports only.",
    "Skickar…": "Sending…", "Misslyckades": "Failed", "NAS:en bekräftade avautentiseringen.": "The NAS confirmed the disconnect.",
    "Databas →": "Database →", "→ NAS-Identifier.": "→ NAS-Identifier.",
    # Authentications and log
    "Sök användarnamn": "Search usernames", "Sök autentiseringar": "Search authentications", "Inga träffar i perioden.": "No matches in this period.", "Inga autentiseringar i perioden.": "No authentications in this period.",
    "Lägg till": "Add", "Kontrollera att post-auth använder sql i sites-enabled/default.": "Check that post-auth uses sql in sites-enabled/default.",
    "Ändringar gjorda i panelen. Lösenord loggas aldrig. Ändringar direkt i databasen syns inte här.": "Changes made in the panel. Passwords are never logged. Changes made directly in the database are not shown here.",
    "Av": "Off", "Händelse": "Event", "Objekt": "Object", "Detaljer": "Details", "Inga händelser än.": "No events yet.",
    # Database tab
    "Vad ska installationen innehålla?": "What should the installation include?", "Återställ val": "Reset choices",
    "Valen styr SQL-filen, inställningarna för mods-available/sql och guiden nedan. De sparas i webbläsaren.": "The choices control the SQL file, the mods-available/sql settings and the guide below. They are saved in the browser.",
    "Databastyp": "Database type", "Operativsystem": "Operating system", "Skapa databas och databasanvändare": "Create database and database user",
    "lösenord från DB_PASSWORD": "password from DB_PASSWORD", "Accounting och sessioner": "Accounting and sessions",
    "Logg över inloggningar": "Login log", "NAS-klienter i databasen": "NAS clients in the database", "annars clients.conf": "otherwise clients.conf",
    "namn, e-post, avdelning i panelen": "name, e-mail, department in the panel", "Spara inte lösenord i loggen": "Do not store passwords in the log",
    "Rensa gammal historik": "Clean up old history", "dagligt jobb": "daily job", "Spara historik i antal dagar": "Keep history for this many days",
    "Testdata": "Test data", "användaren test, NAS 127.0.0.1": "user test, NAS 127.0.0.1", "Ta bort befintliga tabeller först": "Drop existing tables first",
    "raderar data": "deletes data", "Autentisering": "Authentication", "klientcertifikat": "client certificate", "PEAP / TTLS": "PEAP / TTLS",
    "lösenord i krypterad tunnel": "password in an encrypted tunnel", "Kontrollera återkallade certifikat": "Check revoked certificates",
    "CRL, kräver EAP-TLS": "CRL, requires EAP-TLS", "Max samtidiga sessioner": "Max simultaneous sessions", "Tillåt TLS 1.3": "Allow TLS 1.3",
    "kräver FreeRADIUS 3.2": "requires FreeRADIUS 3.2", "Nätverk": "Network", "Switchar och accesspunkter": "Switches and access points",
    "Cisco och UniFi": "Cisco and UniFi", "RADIUS-serverns IP-adress": "RADIUS server IP address", "Normalisera MAC-adresser": "Normalise MAC addresses",
    "Avautentisering": "Disconnect", "CoA, kräver accounting": "CoA, requires accounting", "NAS-Identifier i radacct": "NAS-Identifier in radacct",
    "krävs av UniFi": "required by UniFi", "Panelen": "Panel", "Kör panelen som systemd-tjänst": "Run the panel as a systemd service",
    "HTTPS med nginx": "HTTPS with nginx", "Filer för installationen": "Installation files", "SQL-fil": "SQL file",
    "Ladda ner install.sh": "Download install.sh", "Ladda ner .sql": "Download .sql", "Nuvarande anslutning": "Current connection",
    "Ansluten": "Connected", "Fel": "Error", "Server": "Server", "kolumnen finns": "column exists", "kolumnen saknas": "column missing",
    "Tabell": "Table", "Rader": "Rows", "saknas": "missing", "Guide: från noll till fungerande FreeRADIUS": "Guide: from zero to a working FreeRADIUS",
    "SQL-koden kopierades.": "The SQL code was copied.", "Skriptet kopierades.": "The script was copied.",
    "Skapar en tom databas med de valda tabellerna. Databasnamn, användare och tabellnamn hämtas från inställningarna överst i radius_panel.py.": "Creates an empty database with the selected tables. Database name, user and table names come from the settings at the top of radius_panel.py.",
    "Steg för FreeRADIUS 3.x efter valen ovan, med sökvägar från inställningarna överst i radius_panel.py (": "Steps for FreeRADIUS 3.x based on the choices above, with paths from the settings at the top of radius_panel.py (",
    "). Ändra FR_CONF_DIR, EAP_* och EAP_SERVER_NAME där om dina filer ligger någon annanstans.": "). Change FR_CONF_DIR, EAP_* and EAP_SERVER_NAME there if your files are elsewhere.",
    # Audit log: events
    "användare skapad": "user created", "användare uppdaterad": "user updated", "användare borttagen": "user deleted",
    "grupp skapad": "group created", "grupp uppdaterad": "group updated", "grupp borttagen": "group deleted",
    "NAS skapad": "NAS created", "NAS uppdaterad": "NAS updated", "NAS borttagen": "NAS deleted", "session stängd": "session closed",
    "avautentisering": "disconnect", "avautentisering nekad": "disconnect rejected", "standardregel på": "default rule on",
    "standardregel av": "default rule off", "inloggning": "login", "misslyckad inloggning": "failed login",
    # Restarting FreeRADIUS
    "Starta om FreeRADIUS": "Restart FreeRADIUS", "Starta om nu": "Restart now", "Startar om…": "Restarting…", "Försök igen": "Try again",
    "Senare": "Later", "Igång": "Running", "Startar": "Starting", "Har stoppats av ett fel": "Stopped by an error", "Stoppad": "Stopped",
    "Status okänd": "Status unknown", "FreeRADIUS startades om.": "FreeRADIUS was restarted.",
    "Starta om FreeRADIUS – NAS-klienter har ändrats sedan start": "Restart FreeRADIUS – NAS clients have changed since it started",
    "FreeRADIUS läser NAS-klienterna bara vid start. Ändringen gäller efter en omstart.": "FreeRADIUS reads the NAS clients only at startup. The change takes effect after a restart.",
    "NAS-klienter har ändrats sedan FreeRADIUS startade.": "NAS clients have changed since FreeRADIUS started.",
    "Konfigurationen kontrolleras först. Om den innehåller fel startas FreeRADIUS inte om.": "The configuration is checked first. If it contains errors, FreeRADIUS is not restarted.",
    "Under omstarten, några sekunder, besvaras inga RADIUS-förfrågningar. Switchar och accesspunkter skickar om, men pågående EAP-inloggningar kan behöva börja om.": "During the restart, a few seconds, no RADIUS requests are answered. Switches and access points retry, but EAP logins in progress may have to start over.",
    "NAS-klienten sparades.": "The NAS client was saved.", "NAS-klienten lades till.": "The NAS client was added.",
    "i mods-available/sql, och bara vid start. Starta om FreeRADIUS efter ändringar.": "in mods-available/sql, and only at startup. Restart FreeRADIUS after changes.",
    "Omstart från panelen är avstängd. Sätt FR_RESTART_COMMAND överst i radius_panel.py.": "Restarting from the panel is turned off. Set FR_RESTART_COMMAND at the top of radius_panel.py.",
    "FreeRADIUS startas redan om.": "FreeRADIUS is already being restarted.",
    "Konfigurationen godkändes inte, så FreeRADIUS startades inte om. Rätta felet nedan och försök igen.": "The configuration was not accepted, so FreeRADIUS was not restarted. Fix the error below and try again.",
    "Omstarten misslyckades.": "The restart failed.",
    "Panelen saknar behörighet att köra kommandot. Lägg till regeln nedan i /etc/sudoers.d/radius-panel med sudo visudo -f /etc/sudoers.d/radius-panel och försök igen.": "The panel is not allowed to run the command. Add the rule below to /etc/sudoers.d/radius-panel with sudo visudo -f /etc/sudoers.d/radius-panel and try again.",
    "FreeRADIUS omstartad": "FreeRADIUS restarted", "omstart av FreeRADIUS avbruten": "FreeRADIUS restart cancelled",
    "omstart av FreeRADIUS misslyckades": "FreeRADIUS restart failed",
    # Server error messages (fixed)
    "Fel användarnamn eller lösenord.": "Wrong username or password.", "Okänt anrop.": "Unknown request.", "Ogiltig JSON.": "Invalid JSON.",
    "Sidan finns inte.": "Page not found.", "Saknar X-Requested-With.": "Missing X-Requested-With.", "För stor förfrågan.": "Request too large.",
    "Okänd lösenordstyp.": "Unknown password type.", "Lösenordet får vara högst 128 tecken.": "The password may be at most 128 characters.",
    "Användaren behöver minst ett lösenord, en grupp eller ett attribut för att sparas.": "The user needs at least a password, a group or an attribute to be saved.",
    "En grupp utan attribut och medlemmar sparas inte i FreeRADIUS. Lägg till minst ett attribut eller en medlem.": "A group without attributes and members is not stored in FreeRADIUS. Add at least one attribute or member.",
    "E-postadressen ser inte giltig ut.": "The e-mail address does not look valid.",
    "Adressen måste vara en IP-adress, ett nät (t.ex. 10.0.0.0/24) eller ett värdnamn.": "The address must be an IP address, a network (e.g. 10.0.0.0/24) or a hostname.",
    "Kortnamnet måste vara 1–32 tecken (bokstäver, siffror, punkt, bindestreck, understreck).": "The short name must be 1–32 characters (letters, digits, dot, hyphen, underscore).",
    "Ogiltig NAS-typ.": "Invalid NAS type.", "Den delade hemligheten måste vara 1–60 tecken utan mellanslag och citattecken.": "The shared secret must be 1–60 characters without spaces or quotes.",
    "Portar måste vara ett heltal.": "Ports must be a whole number.", "NAS-klienten finns inte längre.": "The NAS client no longer exists.",
    "NAS-klienten finns inte.": "The NAS client does not exist.", "Sessionen är redan avslutad eller finns inte.": "The session is already closed or does not exist.",
    "Sessionen finns inte.": "The session does not exist.", "Sessionen är redan avslutad.": "The session is already closed.",
    "Okänt läge för avautentisering.": "Unknown disconnect mode.", "Välj ett läge för standardregeln.": "Choose a mode for the default rule.",
    "Auth-Type sätts av läget och kan inte läggas till som extra villkor.": "Auth-Type is set by the mode and cannot be added as an extra condition.",
    "Läget Endast standardattribut behöver minst ett svarsattribut.": "The Default attributes only mode needs at least one reply attribute.",
    "Standardregeln tas bort genom att stänga av den under Standardregel.": "The default rule is removed by turning it off under Default rule.",
    "Okänd databastyp. Välj mysql, postgresql eller sqlite.": "Unknown database type. Choose mysql, postgresql or sqlite.",
    # Names used in error messages
    "Användarnamnet": "The username", "Gruppnamnet": "The group name", "Namnet": "The name",
}

# Patterns for texts with numbers or names. $1, $2 … are replaced with translated groups.
TR_PAT = [
    (r"^(\d+)–(\d+) av (\d+)$", "$1–$2 of $3"), (r"^(\d+) av (\d+)$", "$1 of $2"), (r"^(\d+) rader$", "$1 lines"),
    (r"^(\d+) användare$", "$1 users"), (r"^(\d+) medlemmar$", "$1 members"), (r"^(\d+) attribut$", "$1 attributes"),
    (r"^(\d+) attr\)$", "$1 attr)"), (r"^\((\d+) attr\)$", "($1 attr)"),
    (r"^(\d+) min sedan$", "$1 min ago"), (r"^(\d+) h sedan$", "$1 h ago"), (r"^(\d+) d sedan$", "$1 d ago"),
    (r"^Uppdaterad (.+)$", "Updated $1"), (r"^Autentiseringar, senaste (.+)$", "Authentications, last $1"),
    (r"^Veckan från (.+)$", "Week from $1"), (r"^Avslutad (.+)$", "Ended $1"), (r"^Skapad (.+)$", "Created $1"),
    (r"^ändrad (.+)$", "changed $1"), (r"^Ner$", "Down"), (r"^upp (.+)$", "up $1"), (r"^Tema: (.+)$", "Theme: $1"),
    (r"^(.+) lades till\. Spara för att verkställa\.$", "$1 added. Save to apply."), (r"^(.+) lades till som (.+)\.$", "$1 was added as $2."),
    (r"^på UDP (\d+), klient$", "on UDP $1, client"), (r"^på UDP (\d+)\.$", "on UDP $1."),
    (r"^\((.*)\) tas bort\. Gäller efter omstart av FreeRADIUS\.$", "($1) is deleted. Takes effect after FreeRADIUS restarts."),
    (r"^är nu spärrad men har en aktiv session\. Spärren gäller först vid nästa inloggning\.$", "is now disabled but has an active session. The block applies from the next login."),
    (r"^är nu spärrad men har (\d+) aktiva sessioner\. Spärren gäller först vid nästa inloggning\.$", "is now disabled but has $1 active sessions. The block applies from the next login."),
    (r"^Kopia av (.+)$", "Copy of $1"), (r"^Medlem i (.+)$", "Member of $1"), (r"^Skickat: (.+)$", "Sent: $1"),
    (r"^Avautentisera (\d+) sessioner$", "Disconnect $1 sessions"), (r"^(\d+) sessioner avautentiserades\.$", "$1 sessions were disconnected."),
    (r"^(\d+) av (\d+) lyckades\.$", "$1 of $2 succeeded."),
    (r"^NAS-Identifier är okänt för (\d+) av sessionerna och skickas inte\. UniFi och vissa andra NAS:er kräver det och svarar då med NAK\. Se$",
     "NAS-Identifier is unknown for $1 of the sessions and is not sent. UniFi and some other NAS devices require it and answer with NAK. See"),
    (r"^NAS-Identifier är okänt för sessionen och skickas inte\. UniFi och vissa andra NAS:er kräver det och svarar då med NAK\. Se$",
     "NAS-Identifier is unknown for the session and is not sent. UniFi and some other NAS devices require it and answer with NAK. See"),
    (r"^Fyll i (.+)\.$", "Fill in $1."), (r"^Gruppen (.+) skapas när du sparar\. Lägg till attribut på fliken Grupper\.$", "The group $1 is created when you save. Add attributes on the Groups tab."),
    (r"^Användaren (.+) finns inte\. Skapa den först\.$", "The user $1 does not exist. Create it first."),
    (r"^(.+) lades till som MAB-användare med iPSK\.$", "$1 was added as a MAB user with iPSK."), (r"^(.+) lades till som MAB-användare\.$", "$1 was added as a MAB user."),
    (r"^Standardregeln är på\. (\d+) spärrade användare skyddades med Fall-Through\.$", "The default rule is on. $1 disabled users were protected with Fall-Through."),
    (r"^Installerar och konfigurerar FreeRADIUS, databasen och panelen på (.+)\. Lägg radius_panel\.py och mappen certs/ bredvid skriptet och kör sudo bash install\.sh\.$",
     "Installs and configures FreeRADIUS, the database and the panel on $1. Put radius_panel.py and the certs/ folder next to the script and run sudo bash install.sh."),
    (r"^Installerar och konfigurerar FreeRADIUS, databasen på (.+)\. Lägg radius_panel\.py och mappen certs/ bredvid skriptet och kör sudo bash install\.sh\.$",
     "Installs and configures FreeRADIUS and the database on $1. Put radius_panel.py and the certs/ folder next to the script and run sudo bash install.sh."),
    (r"^(\d+) h (\d+) min$", "$1 h $2 min"),
    # Server error messages with names
    (r"^Användaren (.+) finns inte\.$", "The user $1 does not exist."), (r"^Användaren (.+) finns inte längre\.$", "The user $1 no longer exists."),
    (r"^Det finns redan en användare som heter (.+)\.$", "A user named $1 already exists."),
    (r"^Det finns redan en grupp som heter (.+)\. Öppna den i listan för att ändra den\.$", "A group named $1 already exists. Open it in the list to edit it."),
    (r"^Det finns redan en NAS-klient med adressen (.+)\.$", "A NAS client with the address $1 already exists."),
    (r"^Gruppen (.+) finns inte\.$", "The group $1 does not exist."), (r"^Gruppen (.+) är reserverad för standardregeln\. Ändra den under Standardregel\.$", "The group $1 is reserved for the default rule. Edit it under Default rule."),
    (r"^Gruppen (.+) är reserverad för standardregeln\.$", "The group $1 is reserved for the default rule."),
    (r"^Namnet (.+) är reserverat för standardregeln\.$", "The name $1 is reserved for the default rule."), (r"^(.+) hanteras av standardregeln\.$", "$1 is handled by the default rule."),
    (r"^Fältet (.+) får vara högst (\d+) tecken utan styrtecken\.$", "The field $1 may be at most $2 characters without control characters."),
    (r"^Prioriteten för (.+) måste vara ett heltal\.$", "The priority for $1 must be a whole number."),
    (r"^(.+) måste vara 1–64 tecken utan styrtecken\.$", "$1 must be 1–64 characters without control characters."),
    (r"^(.+), rad (\d+): lösenord anges i lösenordsfältet, inte som attribut\.$", "$1, row $2: passwords go in the password field, not as attributes."),
    (r"^(.+), rad (\d+): ogiltigt attributnamn (.+)\.$", "$1, row $2: invalid attribute name $3."),
    (r"^(.+), rad (\d+): operatorn (.+) är inte tillåten här \((.+)\)\.$", "$1, row $2: the operator $3 is not allowed here ($4)."),
    (r"^(.+), rad (\d+): värdet får vara högst 253 tecken utan styrtecken\.$", "$1, row $2: the value may be at most 253 characters without control characters."),
    (r"^Ingen delad hemlighet hittades för (.+)\. Lägg till NAS:en under NAS-klienter eller i COA_SECRETS överst i filen\.$", "No shared secret was found for $1. Add the NAS under NAS clients or in COA_SECRETS at the top of the file."),
    (r"^Svaret från (.+) hade fel autentisering\. Den delade hemligheten stämmer troligen inte\.$", "The response from $1 had the wrong authenticator. The shared secret is probably wrong."),
    (r"^Inget svar från (.+) efter (\d+) försök\. Kontrollera att NAS:en tar emot CoA \(Cisco: 'aaa server radius dynamic-author' med client för RADIUS-servern\) och att brandväggen släpper UDP (\d+)\.$",
     "No response from $1 after $2 attempts. Check that the NAS accepts CoA (Cisco: 'aaa server radius dynamic-author' with a client for the RADIUS server) and that the firewall allows UDP $3."),
    (r"^(.+) = (.+) går inte att använda i en CREATE-sats\. Använd bara bokstäver, siffror och understreck, eller avmarkera att databas och användare skapas\.$",
     "$1 = $2 cannot be used in a CREATE statement. Use only letters, digits and underscores, or untick creating the database and user."),
    (r"^Databasfel: (.+)$", "Database error: $1"),
    (r"^Igång sedan (.+)$", "Running since $1"), (r"^Tjänsten (.+) finns inte på den här datorn$", "The service $1 does not exist on this computer"),
    (r"^FreeRADIUS är inte igång efter omstarten \(status (.+)\)\. Se journalctl -u (.+)\.$", "FreeRADIUS is not running after the restart (status $1). See journalctl -u $2."),
]

# Phrases in generated documents (guide, install.sh, SQL file), error messages and the audit log. Longest first.
TR_DOC = {
    # Guide: headings
    "Installera FreeRADIUS och databasen": "Install FreeRADIUS and the database", "Skapa databasen": "Create the database",
    "Koppla FreeRADIUS till databasen (mods-available/sql)": "Connect FreeRADIUS to the database (mods-available/sql)",
    "Använd databasen vid inloggning, accounting och loggning": "Use the database for logins, accounting and logging",
    "Använd databasen vid inloggning och loggning": "Use the database for logins and logging", "Använd databasen vid inloggning, accounting": "Use the database for logins and accounting",
    "Använd databasen vid inloggning": "Use the database for logins", "Certifikatfiler och rättigheter": "Certificate files and permissions",
    "Peka EAP på certifikaten (mods-available/eap)": "Point EAP at the certificates (mods-available/eap)",
    "TTLS och PEAP: servercertifikat och klientprofil": "TTLS and PEAP: server certificate and client profile",
    "Återkallade certifikat (CRL)": "Revoked certificates (CRL)", "Koppla klientcertifikat till användare i panelen": "Link client certificates to users in the panel",
    "PEAP och TTLS: skicka svar från tunneln och använd attribut i tunneln": "PEAP and TTLS: send replies from the tunnel and use attributes in the tunnel",
    "Konfigurera switchar och accesspunkter": "Configure switches and access points", "NAS-Identifier för avautentisering (UniFi)": "NAS-Identifier for disconnect (UniFi)",
    "Rensa gammal historik": "Clean up old history", "Kör panelen som tjänst": "Run the panel as a service", "HTTPS framför panelen (nginx)": "HTTPS in front of the panel (nginx)",
    "Testa och checklista": "Testing and checklist",
    # Guide: labels
    "Paket (Debian/Ubuntu)": "Packages (Debian/Ubuntu)", "Paket (RHEL/Rocky/Alma)": "Packages (RHEL/Rocky/Alma)",
    "Öppna RADIUS-portarna i brandväggen": "Open the RADIUS ports in the firewall", "Importera SQL-filen": "Import the SQL file",
    "Aktivera modulen och skydda lösenordet": "Enable the module and protect the password", "I blocket sql { … }": "In the sql { … } block",
    "Spara inte lösenord i ": "Do not store passwords in ", "Kontrollera att sql används i rätt sektioner": "Check that sql is used in the right sections",
    "NAS-klienter i ": "NAS clients in ", "Kopiera filerna till FreeRADIUS": "Copy the files to FreeRADIUS",
    "Kontrollera att kedjan och nyckeln hör ihop": "Check that the chain and the key belong together", "I blocket eap { … }": "In the eap { … } block",
    "Inställningar i klientens wifi- eller nätverksprofil": "Settings in the client's Wi-Fi or network profile",
    "Valfritt: eget servercertifikat för TTLS/PEAP": "Optional: separate server certificate for TTLS/PEAP",
    "Testa TTLS med eapol_test, filen ttls.conf": "Test TTLS with eapol_test, file ttls.conf",
    "Lägg CA och CRL i katalogen och skapa hash-länkar": "Put CA and CRL in the directory and create hash links",
    "Testa EAP-TLS med eapol_test, filen eap-tls.conf": "Test EAP-TLS with eapol_test, file eap-tls.conf",
    ", först i sektionen post-auth { … }": ", first in the post-auth { … } section",
    ", sektionen post-auth { … }: ändra if (0) till if (1)": ", post-auth { … } section: change if (0) to if (1)",
    ", sektionen post-auth { … }: ska redan finnas": ", post-auth { … } section: should already be there",
    "sql i inner-tunnel": "sql in inner-tunnel", "Cisco IOS/IOS-XE (switch med 802.1X och MAB)": "Cisco IOS/IOS-XE (switch with 802.1X and MAB)",
    "Cisco: valfritt, inloggning på switchen med RADIUS (snabbvalet Cisco admin)": "Cisco: optional, login to the switch with RADIUS (the Cisco admin preset)",
    "UniFi (menynamnen skiljer något mellan versioner av UniFi Network)": "UniFi (menu names differ slightly between UniFi Network versions)",
    "Befintlig databas utan kolumnen": "Existing database without the column", "Låt FreeRADIUS fylla i kolumnen": "Let FreeRADIUS fill in the column",
    "Gör filen körbar": "Make the file executable", "Användare, filer och systemd-tjänst": "User, files and systemd service",
    "Installera nginx": "Install nginx", "Felsökningsläge: visar varje steg i varje förfrågan": "Debug mode: shows every step of every request",
    "Grundtest med radtest från RADIUS-servern": "Basic test with radtest from the RADIUS server",
    # Guide: intros and notes
    "Installera FreeRADIUS, SQL-drivrutinen för FreeRADIUS, databasservern och Python-drivrutinen som panelen använder. install.sh ovan gör alla steg som går att automatisera på servern. Stegen här visar vad skriptet gör och hur man gör det för hand.":
        "Install FreeRADIUS, the FreeRADIUS SQL driver, the database server and the Python driver the panel uses. install.sh above performs every step that can be automated on the server. The steps here show what the script does and how to do it by hand.",
    "Python-drivrutinen installeras som systempaket. pip install fungerar inte direkt på nyare Debian/Ubuntu (PEP 668).": "The Python driver is installed as a system package. pip install does not work directly on newer Debian/Ubuntu (PEP 668).",
    "SQLite-drivrutinen för FreeRADIUS ingår i grundpaketet på Debian/Ubuntu.": "The FreeRADIUS SQLite driver is included in the base package on Debian/Ubuntu.",
    "eapol_test finns inte som paket på RHEL. Bygg det från wpa_supplicant-källkoden eller testa från en Debian/Ubuntu-dator.": "eapol_test is not packaged on RHEL. Build it from the wpa_supplicant source or test from a Debian/Ubuntu machine.",
    "Ladda ner SQL-filen ovan. Den följer samma val som den här guiden: tabeller, databasanvändare och eventuell testdata.": "Download the SQL file above. It follows the same choices as this guide: tables, database user and any test data.",
    "Panelen behöver skrivrätt till SQLite-filen och katalogen. Kör panelen som en användare i gruppen ": "The panel needs write access to the SQLite file and directory. Run the panel as a user in the group ",
    " (se steget om panelen som tjänst).": " (see the step about running the panel as a service).",
    "Testdatan lägger till användaren test med lösenordet test123": "The test data adds the user test with the password test123",
    " och NAS-klienten 127.0.0.1 med hemligheten testing123": " and the NAS client 127.0.0.1 with the secret testing123", ". Ta bort dem när allt fungerar.": ". Remove them when everything works.",
    " används bara av panelen, för namn, e-post, telefon, avdelning och kommentar på användare. FreeRADIUS läser den inte.": " is used only by the panel, for name, e-mail, phone, department and comment on users. FreeRADIUS does not read it.",
    "Tabellen ": "The table ", "Kontrollera efteråt i panelens databasflik att alla tabeller hittas.": "Afterwards, check on the panel's database tab that all tables are found.",
    "Aktivera sql-modulen och ändra raderna nedan i ": "Enable the sql module and change the lines below in ", ". Övriga rader kan stå kvar.": ". Other lines can stay as they are.",
    "driver måste ändras. Med standardvärdet rlm_sql_null startar FreeRADIUS utan fel men läser och skriver ingenting i databasen.": "driver must be changed. With the default rlm_sql_null FreeRADIUS starts without errors but reads and writes nothing in the database.",
    "Debian lägger ett tls { … }-block inuti mysql { … } som pekar på certifikatfiler som inte finns. Kommentera bort hela tls-blocket om FreeRADIUS inte kan ansluta till MariaDB.": "Debian puts a tls { … } block inside mysql { … } that points to certificate files that do not exist. Comment out the whole tls block if FreeRADIUS cannot connect to MariaDB.",
    "default_user_profile krävs för standardregeln. Slå på regeln under Grupper → Standardregel i panelen.": "default_user_profile is required for the default rule. Turn the rule on under Groups → Default rule in the panel.",
    "NAS-klienterna i databasen läses bara när FreeRADIUS startar. Starta om efter ändringar under NAS-klienter.": "The NAS clients in the database are read only when FreeRADIUS starts. Restart after changes under NAS clients.",
    "Standardfilerna innehåller redan -sql i de flesta sektioner. Minustecknet betyder att modulen hoppas över om den inte är laddad. Kontrollera att raderna inte är bortkommenterade.": "The default files already contain -sql in most sections. The minus sign means the module is skipped if it is not loaded. Check that the lines are not commented out.",
    "Inställningarna för inner-tunnel finns i steget om PEAP och TTLS.": "The inner-tunnel settings are in the step about PEAP and TTLS.",
    "Simultaneous-Use räknar öppna sessioner i radacct. Sessioner som hängt sig kan stängas under Sessioner i panelen.": "Simultaneous-Use counts open sessions in radacct. Stale sessions can be closed under Sessions in the panel.",
    "Från CA-hanteraren behövs servercertifikatet (typ server, EKU serverAuth) med nyckel och kedja": "From the CA manager you need the server certificate (type server, EKU serverAuth) with key and chain",
    ", samt certifikatet för den CA som utfärdar klientcertifikaten. Klientcertifikaten ska vara av typ klient (EKU clientAuth).": ", and the certificate of the CA that issues the client certificates. The client certificates must be of type client (EKU clientAuth).",
    ", samt CA-certifikatet som klienterna ska lita på.": ", and the CA certificate the clients should trust.",
    "Servercertifikatet behöver EKU serverAuth, annars vägrar Windows att ansluta. Ett DNS-namn i SAN gör det enkelt att låsa klientprofilen till rätt server.": "The server certificate needs EKU serverAuth, otherwise Windows refuses to connect. A DNS name in the SAN makes it easy to lock the client profile to the right server.",
    "Om servercertifikatet och klientcertifikaten kommer från olika CA ska ": "If the server certificate and the client certificates come from different CAs, ",
    " innehålla klient-CA:n.": " must contain the client CA.", "certificate_file ska innehålla hela kedjan utom roten.": "certificate_file must contain the whole chain except the root.",
    "Ändra raderna nedan i ": "Change the lines below in ", ". Modulen är aktiverad som standard.": ". The module is enabled by default.",
    "Klienter som bara klarar EAP-TLS svarar med NAK på PEAP och byter metod själva, så default_eap_type = peap fungerar även för dem.": "Clients that only support EAP-TLS answer PEAP with a NAK and switch method themselves, so default_eap_type = peap works for them too.",
    "Ta bort eller kommentera ut blocken för metoder du inte använder, till exempel md5, leap och gtc.": "Remove or comment out the blocks for methods you do not use, for example md5, leap and gtc.",
    "TTLS och PEAP använder bara ett servercertifikat. Klienten bygger en krypterad tunnel och loggar sedan in med användarnamn och lösenord från panelen.": "TTLS and PEAP use only a server certificate. The client builds an encrypted tunnel and then logs in with a username and password from the panel.",
    "MSCHAPv2 kräver lösenordstypen Cleartext-Password eller NT-Password i panelen. TTLS med PAP fungerar även med SSHA-hashade lösenord.": "MSCHAPv2 requires the password type Cleartext-Password or NT-Password in the panel. TTLS with PAP also works with SSHA-hashed passwords.",
    "Utan CA-certifikat och servernamn i klientprofilen kan klienten luras att skicka lösenordet till en falsk server.": "Without a CA certificate and server name in the client profile, the client can be tricked into sending the password to a fake server.",
    "Sätt EAP_SERVER_NAME överst i radius_panel.py så visas ditt servernamn här, och EAP_TTLS_CERT/EAP_TTLS_KEY om TTLS/PEAP ska ha eget certifikat.": "Set EAP_SERVER_NAME at the top of radius_panel.py to show your server name here, and EAP_TTLS_CERT/EAP_TTLS_KEY if TTLS/PEAP should have its own certificate.",
    "Med check_crl vägrar FreeRADIUS klientcertifikat som är återkallade i CA-hanteraren. OpenSSL hittar CA och CRL i katalogen via hash-länkar.": "With check_crl FreeRADIUS refuses client certificates that are revoked in the CA manager. OpenSSL finds the CA and CRL in the directory through hash links.",
    "Viktigt: när en CRL passerar sitt nextUpdate-datum nekas alla klienter. Förnya CRL:en i god tid, kopiera hit, kör rehash och starta om, gärna med ett schemalagt jobb.": "Important: when a CRL passes its nextUpdate date, all clients are rejected. Renew the CRL in good time, copy it here, run rehash and restart, preferably with a scheduled job.",
    "Vid EAP-TLS är användarnamnet den identitet klienten skickar, vanligen certifikatets CN. Skapa användaren i panelen med samma namn och utan lösenord.": "With EAP-TLS the username is the identity the client sends, usually the certificate CN. Create the user in the panel with the same name and no password.",
    "check_cert_cn hindrar en klient från att skicka någon annans namn för att få dennes VLAN. Windows datorcertifikat skickar host/dator.domän, så justera i så fall regeln.": "check_cert_cn stops a client from sending someone else's name to get their VLAN. Windows computer certificates send host/computer.domain, so adjust the rule in that case.",
    "Ta bort reject vid notfound om alla giltiga certifikat ska godkännas.": "Remove the reject on notfound if all valid certificates should be accepted.",
    " Standardregeln i läget Endast standardattribut gör att alla räknas som hittade.": " The default rule in Default attributes only mode makes everyone count as found.",
    "Kontrollera med ": "Check with ", " -X att sql.authorize körs i post-auth och att VLAN-attributen finns i Access-Accept.": " -X that sql.authorize runs in post-auth and that the VLAN attributes are in the Access-Accept.",
    "Vid PEAP och TTLS slås användaren upp i inner-tunnel. För att VLAN och andra svarsattribut från panelen ska nå NAS:en måste de kopieras ut ur tunneln.": "With PEAP and TTLS the user is looked up in inner-tunnel. For VLAN and other reply attributes from the panel to reach the NAS, they must be copied out of the tunnel.",
    "copy_request_to_tunnel = yes (steget om EAP) gör att kontrollattribut som Calling-Station-Id och NAS-IP-Address fungerar i tunneln.": "copy_request_to_tunnel = yes (the EAP step) makes check attributes such as Calling-Station-Id and NAS-IP-Address work in the tunnel.",
    "use_tunneled_reply = yes gör samma sak i 3.0 men är föråldrat och borttaget i 3.2. Använd inte båda, då dubbleras attributen.": "use_tunneled_reply = yes does the same in 3.0 but is deprecated and removed in 3.2. Do not use both, or the attributes are duplicated.",
    "NAS:en pekas mot FreeRADIUS på ": "Point the NAS at FreeRADIUS on ", ". Lägg till varje NAS, eller hela nätet den finns i, ": ". Add each NAS, or the whole network it is in, ",
    "under NAS-klienter i panelen med samma delade hemlighet och starta om FreeRADIUS.": "under NAS clients in the panel with the same shared secret and restart FreeRADIUS.",
    "i clients.conf med samma delade hemlighet.": "in clients.conf with the same shared secret.",
    "Panelen skickar avautentisering själv, från datorn den körs på, till UDP ": "The panel sends disconnects itself, from the machine it runs on, to UDP ",
    " på NAS:en. NAS:en måste godkänna den adressen som CoA-klient (": " on the NAS. The NAS must accept that address as a CoA client (",
    " ovan om panelen körs på RADIUS-servern).": " above if the panel runs on the RADIUS server).",
    "Varje UniFi-AP är en egen NAS med egen IP. Lägg in AP-nätet som ett nät, t.ex. 10.0.20.0/24, så räcker en rad.": "Each UniFi AP is its own NAS with its own IP. Add the AP network as a network, e.g. 10.0.20.0/24, and one row is enough.",
    "Cisco skickar MAC-adressen som användarnamn vid MAB i formatet aabbccddeeff, samma som panelens MAB-hjälp.": "Cisco sends the MAC address as username for MAB in the format aabbccddeeff, the same as the panel's MAB helper.",
    "Med MAC-normalisering får Calling-Station-Id formatet AA-BB-CC-DD-EE-FF oavsett NAS, vilket är det format snabbvalet Lås till MAC använder.": "With MAC normalisation Calling-Station-Id gets the format AA-BB-CC-DD-EE-FF regardless of NAS, which is the format the Lock to MAC preset uses.",
    "Accounting är avstängt i valen, så sessioner och avautentisering fungerar inte.": "Accounting is turned off in the choices, so sessions and disconnect will not work.",
    "UniFi kräver NAS-Identifier i Disconnect-Request. SQL-filen ovan skapar kolumnen nasidentifier i radacct. FreeRADIUS behöver fylla i den.": "UniFi requires NAS-Identifier in Disconnect-Request. The SQL file above creates the nasidentifier column in radacct. FreeRADIUS needs to fill it in.",
    "Nya sessioner får värdet vid Start eller nästa Interim-Update. Sessionslistan visar NAS-Identifier under NAS-adressen.": "New sessions get the value at Start or the next Interim-Update. The session list shows NAS-Identifier below the NAS address.",
    "Ett dagligt jobb tar bort inloggningsloggar och avslutade sessioner äldre än ": "A daily job deletes login logs and closed sessions older than ",
    " dagar, och stänger sessioner som inte uppdaterats på ett dygn.": " days, and closes sessions that have not been updated for a day.",
    "Stängningen av hängande sessioner förutsätter att NAS:en skickar Interim-Update oftare än en gång per dygn. Annars stängs långa sessioner felaktigt.": "Closing stale sessions assumes the NAS sends Interim-Update more often than once a day. Otherwise long sessions are closed by mistake.",
    "Antalet dagar ändras under Rensa gammal historik i valen ovan.": "The number of days is changed under Clean up old history in the choices above.",
    "Panelen körs som en egen systemanvändare och startar automatiskt. Granskningsloggen hamnar i /opt/radius-panel.": "The panel runs as its own system user and starts automatically. The audit log is stored in /opt/radius-panel.",
    "radius_panel.py innehåller databasens lösenord och panelens administratörslösenord. Därför chmod 640.": "radius_panel.py contains the database password and the panel's admin password. Hence chmod 640.",
    "Uppdatera panelen genom att ersätta filen och köra sudo systemctl restart radius-panel.": "Update the panel by replacing the file and running sudo systemctl restart radius-panel.",
    "Panelen lyssnar fortsatt på 127.0.0.1, och nginx tar emot HTTPS. Ett servercertifikat från CA-hanteraren fungerar.": "The panel keeps listening on 127.0.0.1, and nginx accepts HTTPS. A server certificate from the CA manager works.",
    "Sätt ADMIN_PASSWORD överst i radius_panel.py. Panelen kräver det bara när den själv lyssnar på nätet, men bakom nginx är den annars öppen för alla som når nginx.": "Set ADMIN_PASSWORD at the top of radius_panel.py. The panel only requires it when it listens on the network itself, but behind nginx it is otherwise open to anyone who can reach nginx.",
    "Begränsa gärna åtkomsten till admin-nätet med allow/deny i nginx.": "Consider restricting access to the admin network with allow/deny in nginx.",
    "radtest testar lösenord (PAP) utan switch. Den lokala klienten 127.0.0.1 med hemligheten testing123 finns i clients.conf som standard.": "radtest tests passwords (PAP) without a switch. The local client 127.0.0.1 with the secret testing123 is in clients.conf by default.",
    "Databasfliken: alla valda tabeller hittas och anslutningen är grön.": "Database tab: all selected tables are found and the connection is green.",
    "radtest ger Access-Accept, och svarsattributen från panelen syns i svaret.": "radtest gives Access-Accept, and the reply attributes from the panel appear in the reply.",
    "Autentiseringar: försöket syns med rätt resultat.": "Authentications: the attempt appears with the right result.",
    "Sessioner: en riktig inloggning via switch eller AP syns som aktiv session efter en stund.": "Sessions: a real login through a switch or AP appears as an active session after a while.",
    "Avautentisera en testklient. Svaret ska vara Disconnect-ACK eller CoA-ACK.": "Disconnect a test client. The answer should be Disconnect-ACK or CoA-ACK.",
    "Standardregeln: en okänd MAC via MAB får svarsattributen från regeln.": "Default rule: an unknown MAC through MAB gets the reply attributes from the rule.",
    # Guide: code and client profile
    "# CA-certifikat: rot-CA, och eventuell mellanliggande CA efter den": "# CA certificate: root CA, followed by any intermediate CA",
    "# EAP-TLS: authorize avbryts av eap-modulen, så användarens attribut och spärr hämtas här": "# EAP-TLS: authorize is cut short by the eap module, so the user's attributes and block are fetched here",
    "# Servercertifikatet följt av mellanliggande CA (cert.pem + chain.pem från CA-hanteraren)": "# The server certificate followed by intermediate CA (cert.pem + chain.pem from the CA manager)",
    "# Valfritt: skicka den riktiga användaren i Access-Accept, så att sessionerna visar rätt namn": "# Optional: send the real user in Access-Accept so that sessions show the right name",
    "# sites-enabled/default, i sektionen accounting { ... } direkt efter raden \"sql\"": "# sites-enabled/default, in the accounting { ... } section right after the \"sql\" line",
    "# loggar även nekade försök": "# also logs rejected attempts", "(krävs för sessioner och avautentisering)": "(required for sessions and disconnect)",
    "Anonym identitet      anonymous     (valfritt, döljer användarnamnet utanför tunneln)": "Anonymous identity    anonymous     (optional, hides the username outside the tunnel)",
    "CA-certifikat         den CA som utfärdat servercertifikatet (rot-CA:n, inte servercertifikatet)": "CA certificate        the CA that issued the server certificate (the root CA, not the server certificate)",
    "EAP-metod             TTLS (inre: MSCHAPv2 eller PAP)  eller  PEAP (inre: MSCHAPv2)": "EAP method            TTLS (inner: MSCHAPv2 or PAP)  or  PEAP (inner: MSCHAPv2)",
    "Identitet / lösenord  användarnamn och lösenord från panelen": "Identity / password   username and password from the panel",
    "Servernamn / domän    ": "Server name / domain  ", "(DNS-namnet i servercertifikatets SAN)": "(the DNS name in the server certificate SAN)",
    "Interim Update           På, t.ex. 600 sekunder": "Interim Update           On, e.g. 600 seconds",
    "Säkerhet                 WPA2/WPA3 Enterprise med RADIUS-profilen ovan": "Security                 WPA2/WPA3 Enterprise with the RADIUS profile above",
    "UniFi Network → Inställningar → Profiler → RADIUS → Skapa ny": "UniFi Network → Settings → Profiles → RADIUS → Create new",
    "UniFi Network → WiFi → nätverket": "UniFi Network → WiFi → the network",
    "VLAN-stöd                På (trådlöst och/eller trådbundet) om VLAN från panelen ska användas": "VLAN support             On (wireless and/or wired) if VLANs from the panel are used",
    "eller för MAB/iPSK       WPA2 Personal + RADIUS MAC-autentisering, MAC-format aabbccddeeff": "or for MAB/iPSK         WPA2 Personal + RADIUS MAC authentication, MAC format aabbccddeeff",
    "Autentiseringsserver     ": "Authentication server    ", "port 1812, delad hemlighet": "port 1812, shared secret", "Accounting               På, ": "Accounting               On, ",
    "# CA som klientcertifikaten måste vara utfärdade av": "# CA that the client certificates must be issued by",
    "# certifikatets CN måste vara samma som identiteten": "# the certificate CN must match the identity",
    "# EAP-TLS har ingen tunnel, raden finns för enhetlighet med peap/ttls": "# EAP-TLS has no tunnel, the line is there for consistency with peap/ttls", "# se steget om CRL": "# see the CRL step",
    "# viktigt: standard är rlm_sql_null, som inte gör något": "# important: the default is rlm_sql_null, which does nothing",
    "# eller ett nät, t.ex. 10.0.0.0/24": "# or a network, e.g. 10.0.0.0/24", "# samma hash som raden ovan": "# same hash as the line above",
    "# eller auth=PAP": "# or auth=PAP", "# tomt om nyckeln är okrypterad, som från CA-hanteraren": "# empty if the key is unencrypted, as from the CA manager",
    "radtest <användare> <lösenord> 127.0.0.1 0 testing123     # användare med Cleartext-Password i panelen": "radtest <user> <password> 127.0.0.1 0 testing123     # user with Cleartext-Password in the panel",
    "# användaren är spärrad i panelen": "# the user is disabled in the panel", "# certifikatet tillhör ingen användare i panelen": "# the certificate belongs to no user in the panel",
    "# MAC som AA-BB-CC-DD-EE-FF": "# MAC as AA-BB-CC-DD-EE-FF", "# avkommentera: krävs för Simultaneous-Use": "# uncomment: required for Simultaneous-Use",
    "# CRL exporterad från CA-hanteraren": "# CRL exported from the CA manager", "# Ctrl+C när du är klar": "# Ctrl+C when you are done",
    "# äldre OpenSSL: ": "# older OpenSSL: ", "# SELinux: tillåt proxy till panelen": "# SELinux: allow proxying to the panel", "# om ufw används": "# if ufw is used",
    "# skrivrätt till SQLite-filen": "# write access to the SQLite file", "# 1.3 stöds först i 3.2 och inte av alla klienter": "# 1.3 is supported only from 3.2 and not by all clients",
    "# kräver FreeRADIUS 3.2": "# requires FreeRADIUS 3.2", "# servercertifikat + mellanliggande CA": "# server certificate + intermediate CA",
    "# det här certifikatet visas för klienten": "# this certificate is shown to the client", "# standard: inget klientcertifikat i TTLS": "# default: no client certificate in TTLS",
    "# Kopiera certifikat och nyckel på samma sätt som i steg 1": "# Copy the certificate and key the same way as in step 1",
    "# loggen": "# the log", "# avkommentera om raden saknas": "# uncomment if the line is missing", "# krävs för Simultaneous-Use": "# required for Simultaneous-Use",
    "# loggar inloggningar till radpostauth": "# logs logins to radpostauth", "# NAS-klienter i clients.conf": "# NAS clients in clients.conf",
    # install.sh
    "#  RADIUS-panel – installation av FreeRADIUS 3.x med ": "#  RADIUS-panel – installation of FreeRADIUS 3.x with ", " på Debian/Ubuntu": " on Debian/Ubuntu", " på RHEL/Rocky/Alma": " on RHEL/Rocky/Alma",
    "#  Skapad ": "#  Created ", " av radius_panel.py": " by radius_panel.py", "#  Val: ": "#  Choices: ",
    "#  Lägg filerna så här och kör:  sudo bash install.sh": "#  Place the files like this and run:  sudo bash install.sh",
    "(valfritt, installeras som tjänst)": "(optional, installed as a service)", "servercertifikat + mellanliggande CA  (för EAP)": "server certificate + intermediate CA  (for EAP)",
    "serverns privata nyckel": "server private key", "CA-certifikat (rot + mellanliggande)": "CA certificate (root + intermediate)",
    "CA-certifikat och CRL                 (om CRL är valt)": "CA certificates and CRL              (if CRL is selected)",
    "certifikat för panelens HTTPS         (om HTTPS är valt)": "certificate for the panel's HTTPS     (if HTTPS is selected)",
    "#  Skriptet tar en säkerhetskopia av ": "#  The script backs up ", " innan något ändras och kan": " before changing anything and can",
    "#  köras flera gånger. Ändringar i FreeRADIUS-filer märks med \"RADIUS-panel\".": "#  be run several times. Changes in FreeRADIUS files are marked with \"RADIUS-panel\".",
    "# Infoga innehållet i fil $3 efter första raden i $1 som matchar $2": "# Insert the contents of file $3 after the first line in $1 that matches $2",
    "# Infoga innehållet i fil $3 sist i sektionen $2 i fil $1": "# Insert the contents of file $3 at the end of section $2 in file $1",
    "# Finns en aktiv rad som matchar $3 i sektionen $2 i fil $1?": "# Is there an active line matching $3 in section $2 of file $1?",
    "Kör skriptet som root: sudo bash install.sh": "Run the script as root: sudo bash install.sh", "Avbröts på rad %s. Se loggen %s": "Stopped at line %s. See the log %s",
    "Kontrollerar operativsystemet": "Checking the operating system", "Skriptet är skapat för ": "The script was created for ",
    ", men det här är $PRETTY_NAME. Skapa ett nytt skript i panelen med rätt operativsystem.": ", but this is $PRETTY_NAME. Create a new script in the panel with the right operating system.",
    "Installerar paket": "Installing packages", "paketen är installerade (logg: $LOG)": "the packages are installed (log: $LOG)",
    "MariaDB körs": "MariaDB is running", "PostgreSQL körs": "PostgreSQL is running",
    "# FreeRADIUS och panelen ansluter med lösenord över 127.0.0.1, men RHEL använder ident som standard": "# FreeRADIUS and the panel connect with a password over 127.0.0.1, but RHEL uses ident by default",
    "Säkerhetskopierar FreeRADIUS-konfigurationen": "Backing up the FreeRADIUS configuration", "kopia: $BACKUP": "backup: $BACKUP",
    "Skapar databasen": "Creating the database", "tabellerna finns": "the tables exist", "Kopplar FreeRADIUS till databasen": "Connecting FreeRADIUS to the database",
    "mods-available/sql är skriven och aktiverad": "mods-available/sql is written and enabled", "lösenord sparas inte i ": "passwords are not stored in ",
    "Hittade inte lösenordsfältet i $Q. Kontrollera post-auth-frågan för hand.": "Did not find the password field in $Q. Check the post-auth query by hand.",
    "# RADIUS-panel-nopass: post-auth sparar inte lösenordet": "# RADIUS-panel-nopass: post-auth does not store the password",
    "Aktiverar sql i sites-available/default": "Enabling sql in sites-available/default", "sql saknas i $sec i $D. Lägg till raden -sql för hand.": "sql is missing in $sec in $D. Add the line -sql by hand.",
    "sql i session (Simultaneous-Use)": "sql in session (Simultaneous-Use)", "# RADIUS-panel: Simultaneous-Use": "# RADIUS-panel: Simultaneous-Use",
    "MAC-adresser normaliseras (rewrite_calling_station_id)": "MAC addresses are normalised (rewrite_calling_station_id)", "# RADIUS-panel: MAC som AA-BB-CC-DD-EE-FF": "# RADIUS-panel: MAC as AA-BB-CC-DD-EE-FF",
    "EAP-TLS hämtar attribut och spärr från SQL i post-auth": "EAP-TLS fetches attributes and block from SQL in post-auth",
    "# RADIUS-panel: EAP-TLS hämtar användarens attribut och spärr från SQL (authorize avbryts av eap)": "# RADIUS-panel: EAP-TLS fetches the user's attributes and block from SQL (authorize is cut short by eap)",
    "# RADIUS-panel: spara NAS-Identifier för avautentisering": "# RADIUS-panel: store NAS-Identifier for disconnect", "NAS-Identifier sparas i ": "NAS-Identifier is stored in ",
    "inner-tunnel skickar svarsattribut ut ur tunneln": "inner-tunnel sends reply attributes out of the tunnel",
    "Hittade inte blocket med outer.session-state i $I. Se guiden i panelen.": "Did not find the outer.session-state block in $I. See the guide in the panel.",
    "Certifikat och EAP": "Certificates and EAP", "servercertifikatet verifieras mot CA": "the server certificate verifies against the CA",
    "servercertifikatet verifieras inte mot ca.pem. Kontrollera kedjan.": "the server certificate does not verify against ca.pem. Check the chain.",
    "CRL installerad": "CRL installed", "certs/crl/*.pem saknas. check_crl är påslaget och FreeRADIUS nekar klientcertifikat tills CRL finns.": "certs/crl/*.pem is missing. check_crl is on and FreeRADIUS rejects client certificates until a CRL exists.",
    "mods-available/eap är skriven": "mods-available/eap is written",
    "certs/server.pem, server.key eller ca.pem saknas. EAP behåller standardinställningarna. Lägg filerna i certs/ och kör skriptet igen.": "certs/server.pem, server.key or ca.pem is missing. EAP keeps the default settings. Put the files in certs/ and run the script again.",
    "# Skapad av RADIUS-panel. Originalet finns i säkerhetskopian av konfigurationskatalogen.": "# Created by RADIUS-panel. The original is in the backup of the configuration directory.",
    "Brandvägg": "Firewall", "ufw släpper UDP 1812–1813": "ufw allows UDP 1812–1813", "ufw är inte aktivt": "ufw is not active",
    "firewalld släpper RADIUS": "firewalld allows RADIUS", "firewalld är inte aktivt": "firewalld is not active",
    "Rensning av gammal historik": "Cleanup of old history", "# RADIUS-panel: tar bort historik äldre än ": "# RADIUS-panel: deletes history older than ",
    " dagar och stänger sessioner utan uppdatering på ett dygn": " days and closes sessions without an update for a day", "dagligt jobb: ": "daily job: ",
    "RADIUS-panel som tjänst": "RADIUS-panel as a service", "panelen körs på ": "the panel runs on ",
    "radius_panel.py saknas bredvid install.sh. Panelen installerades inte som tjänst.": "radius_panel.py is missing next to install.sh. The panel was not installed as a service.",
    "HTTPS med nginx": "HTTPS with nginx", "nginx tar emot HTTPS på port 443": "nginx accepts HTTPS on port 443", "nginx -t misslyckades. Se $LOG.": "nginx -t failed. See $LOG.",
    "ADMIN_PASSWORD är tomt i radius_panel.py. Sätt ett lösenord, annars är panelen öppen för alla som når nginx.": "ADMIN_PASSWORD is empty in radius_panel.py. Set a password, otherwise the panel is open to anyone who can reach nginx.",
    "certs/panel.pem eller panel.key saknas. nginx konfigurerades inte.": "certs/panel.pem or panel.key is missing. nginx was not configured.",
    "# FreeRADIUS egna testcertifikat behövs om EAP-standardinställningarna används (RHEL skapar dem först vid start)": "# FreeRADIUS's own test certificates are needed if the default EAP settings are used (RHEL only creates them at first start)",
    "SELinux: radiusd får normalt inte skriva under /etc. Flytta SQLite-filen till t.ex. /var/lib/radiusd/radius.db (SQLITE_PATH i radius_panel.py).": "SELinux: radiusd may normally not write under /etc. Move the SQLite file to e.g. /var/lib/radiusd/radius.db (SQLITE_PATH in radius_panel.py).",
    "Kontrollerar FreeRADIUS-konfigurationen": "Checking the FreeRADIUS configuration", "konfigurationen är giltig": "the configuration is valid",
    "FreeRADIUS godkänner inte konfigurationen (hela utskriften: $LOG.check). Återställ med:  ": "FreeRADIUS does not accept the configuration (full output: $LOG.check). Restore with:  ",
    "$SVC är omstartad": "$SVC has been restarted", "Testar med radtest": "Testing with radtest", "testanvändaren får Access-Accept": "the test user gets Access-Accept",
    "radtest fick inte Access-Accept. Kör $SVC i felsökningsläge: ": "radtest did not get Access-Accept. Run $SVC in debug mode: ",
    "Ta bort testanvändaren test (och NAS 127.0.0.1) i panelen när allt fungerar.": "Remove the test user test (and NAS 127.0.0.1) in the panel when everything works.",
    "Klart": "Done", "   |   felsökning: ": "   |   debugging: ", "Säkerhetskopia: $BACKUP": "Backup: $BACKUP",
    "Kvar att göra: konfigurera switchar och AP mot den här servern (se guiden i panelens databasflik).": "Still to do: configure switches and APs against this server (see the guide on the panel's database tab).",
    "Att kontrollera:": "To check:",
    "accounting": "accounting", "inloggningslogg": "login log", "NAS i databasen": "NAS in the database", "användarinformation": "user information",
    "testdata": "test data", "standardregel": "default rule", "MAC-normalisering": "MAC normalisation", "inga lösenord i loggen": "no passwords in the log",
    "rensning": "cleanup", "systemd-tjänst": "systemd service",
    "Låt panelen starta om FreeRADIUS (knappen i sidhuvudet)": "Let the panel restart FreeRADIUS (the button in the header)",
    "Sudo-regeln tillåter bara exakt de två kommandona. Panelen kör konfigurationskontrollen först och startar inte om FreeRADIUS om den misslyckas. Kommandona styrs av FR_RESTART_COMMAND och FR_CHECK_COMMAND överst i radius_panel.py.":
        "The sudo rule allows exactly those two commands. The panel runs the configuration check first and does not restart FreeRADIUS if it fails. The commands are set by FR_RESTART_COMMAND and FR_CHECK_COMMAND at the top of radius_panel.py.",
    "# RADIUS-panel: låter panelen kontrollera konfigurationen och starta om FreeRADIUS": "# RADIUS-panel: lets the panel check the configuration and restart FreeRADIUS",
    "panelen får starta om $SVC (/etc/sudoers.d/radius-panel)": "the panel may restart $SVC (/etc/sudoers.d/radius-panel)",
    "sudoers-regeln godkändes inte av visudo. Omstart från panelen fungerar inte.": "visudo did not accept the sudoers rule. Restarting from the panel will not work.",
    # SQL file
    "-- FreeRADIUS 3.x – tom databas för RADIUS-panel": "-- FreeRADIUS 3.x – empty database for RADIUS-panel", " utifrån inställningarna i radius_panel.py": " from the settings in radius_panel.py",
    "-- Skapad ": "-- Created ", "-- Tabeller: ": "-- Tables: ", "-- Val: ": "-- Choices: ", "-- Importera som superanvändare:": "-- Import as superuser:",
    "-- Importera:": "-- Import:", "-- VARNING: tar bort befintliga tabeller och all data i dem": "-- WARNING: drops existing tables and all data in them",
    "-- Testdata: ta bort när installationen fungerar (läggs bara in om raden saknas)": "-- Test data: remove when the installation works (only inserted if the row is missing)",
    "-- Databasanvändare för FreeRADIUS och panelen (lösenord från DB_PASSWORD)": "-- Database user for FreeRADIUS and the panel (password from DB_PASSWORD)",
    "-- '%' tillåter anslutning från alla adresser. Byt gärna mot FreeRADIUS- och panelserverns IP.": "-- '%' allows connections from any address. Consider replacing it with the FreeRADIUS and panel servers' IP.",
    "-- Matchande inställningar i mods-available/sql:": "-- Matching settings in mods-available/sql:", "'Test med radtest'": "'Test with radtest'",
    "autentiseringslogg": "authentication log", "NAS-klienter i databasen": "NAS clients in the database",
    # Disconnect error messages
    "NAS:en svarade ": "The NAS replied ", " Sessionen finns troligen inte längre på NAS:en. Du kan markera den som avslutad.": " The session probably no longer exists on the NAS. You can mark it as closed.",
    " NAS-Identifier eller NAS-IP-Address stämmer inte med NAS:en.": " NAS-Identifier or NAS-IP-Address does not match the NAS.",
    " NAS:en pekade ut: ": " The NAS pointed out: ", " NAS:en sa inte vilket attribut.": " The NAS did not say which attribute.",
    " Stäng av attributet med COA_SEND_* överst i filen.": " Turn the attribute off with COA_SEND_* at the top of the file.",
    " NAS-Identifier saknas, och vissa NAS:er (t.ex. UniFi) kräver det.": " NAS-Identifier is missing, and some NAS devices (e.g. UniFi) require it.",
    " togs bort efter 401 Unsupported Attribute. Panelen kommer ihåg det för ": " was removed after 401 Unsupported Attribute. The panel remembers this for ",
    " Skickat: ": " Sent: ",
}

# Audit log detail text
TR_AUDIT = {
    "lösenord satt": "password set", "lösenord borttaget": "password removed", "omdöpt från": "renamed from", "spärrad": "disabled",
    "aktiverad": "enabled", "grupper: ": "groups: ", "kontroll: ": "check: ", "svar: ": "reply: ", " medlemmar": " members",
    "kortnamn ": "short name ", ", typ ": ", type ", " till ": " to ", ", svar ": ", reply ", "attribut: ": "attributes: ",
    "släpp in okända MAB-klienter": "accept unknown MAB clients", "konfigurationen godkändes inte": "configuration not accepted", "endast standardattribut": "default attributes only", "villkor: ": "conditions: ",
    " spärrade användare skyddade med Fall-Through": " disabled users protected with Fall-Through",
    " togs bort efter 401 Unsupported Attribute. Panelen kommer ihåg det för ": " was removed after 401 Unsupported Attribute. The panel remembers this for ",
}

_TR_PAT_C = [(re.compile(p), r) for p, r in TR_PAT]
_DOC_KEYS = sorted(TR_DOC, key=len, reverse=True)
_AUD_KEYS = sorted(TR_AUDIT, key=len, reverse=True)


def _tr_word(s):
    if s in TR_EN:
        return TR_EN[s]
    if s and s[0].islower() and s[0].upper() + s[1:] in TR_EN:
        v = TR_EN[s[0].upper() + s[1:]]
        return v[0].lower() + v[1:]
    return s


def tr_msg(s):
    """Translates a whole text: dictionary, patterns, parts separated by ' · ', otherwise document phrases."""
    if not isinstance(s, str) or not s.strip():
        return s
    k = s.strip()
    if k in TR_EN:
        return s.replace(k, TR_EN[k])
    if " · " in k:
        return s.replace(k, " · ".join(tr_msg(p) for p in k.split(" · ")))
    for rx, rep in _TR_PAT_C:
        m = rx.match(k)
        if m:
            out = re.sub(r"\$(\d)", lambda g: _tr_word(m.group(int(g.group(1))) or ""), rep)
            return s.replace(k, out)
    return tr_doc(s)


def tr_doc(s):
    """Replaces known Swedish phrases in a generated document."""
    if not isinstance(s, str):
        return s
    if s.strip() in TR_EN:
        return s.replace(s.strip(), TR_EN[s.strip()])
    for k in _DOC_KEYS:
        if k in s:
            s = s.replace(k, TR_DOC[k])
    return s


def tr_audit(s):
    s = tr_doc(s)
    for k in _AUD_KEYS:
        if k in s:
            s = s.replace(k, TR_AUDIT[k])
    return s


def tr_guide(g):
    for sec in g["sections"]:
        m = re.match(r"^(\d+\. )(.*)$", sec["title"])
        sec["title"] = (m.group(1) + tr_doc(m.group(2))) if m else tr_doc(sec["title"])
        sec["intro"] = tr_doc(sec["intro"])
        sec["notes"] = [tr_doc(n) for n in sec["notes"]]
        for b in sec["blocks"]:
            b["label"] = tr_doc(b["label"])
            b["code"] = tr_doc(b["code"])
    g["snippet"] = tr_doc(g.get("snippet", ""))
    return g



def connect():
    if DBT == "sqlite":
        return DRV.connect(SQLITE_PATH, timeout=10)
    if DBT == "mysql":
        if DRV.__name__ == "pymysql":
            return DRV.connect(host=DB_HOST, port=int(DB_PORT), user=DB_USER, password=DB_PASSWORD,
                               database=DB_NAME, charset="utf8mb4", connect_timeout=5)
        return DRV.connect(host=DB_HOST, port=int(DB_PORT), user=DB_USER, passwd=DB_PASSWORD,
                           db=DB_NAME, charset="utf8mb4", connect_timeout=5)
    return DRV.connect(host=DB_HOST, port=int(DB_PORT), user=DB_USER, password=DB_PASSWORD,
                       dbname=DB_NAME, connect_timeout=5)


class Db:
    """One connection per request. Commit when the block succeeds, rollback on error."""

    def __enter__(self):
        self.c = connect()
        self.cur = self.c.cursor()
        return self

    def __exit__(self, et, ev, tb):
        try:
            if et is None:
                self.c.commit()
            else:
                self.c.rollback()
        finally:
            self.c.close()

    def _x(self, sql, args):
        self.cur.execute(sql if PH == "?" else sql.replace("?", PH), tuple(args))

    def all(self, sql, args=()):
        self._x(sql, args)
        cols = [d[0].lower() for d in self.cur.description]
        return [dict(zip(cols, r)) for r in self.cur.fetchall()]

    def one(self, sql, args=()):
        r = self.all(sql, args)
        return r[0] if r else None

    def val(self, sql, args=()):
        r = self.one(sql, args)
        return list(r.values())[0] if r else None

    def run(self, sql, args=()):
        self._x(sql, args)
        return self.cur.rowcount


def optional(fn, default=None):
    """Runs a query against a table that may not be in use (radacct/radpostauth) in its own connection."""
    try:
        with Db() as db:
            return fn(db)
    except Exception:
        return default


def init_sqlite():
    if DBT == "sqlite" and SQLITE_CREATE_SCHEMA:
        c = connect()
        c.executescript("\n".join(_schema_tables("sqlite")))
        c.commit()
        c.close()


# ─────────────────────────────── Passwords ───────────────────────────────

PW_ATTRS = ["Cleartext-Password", "NT-Password", "SSHA2-512-Password", "SSHA2-256-Password", "SSHA-Password",
            "Crypt-Password", "MD5-Password", "SMD5-Password", "SHA-Password", "SHA1-Password", "SHA2-Password",
            "SSHA2-224-Password", "SSHA2-384-Password", "LM-Password", "Password-With-Header", "User-Password"]
PW_CREATE = ["Cleartext-Password", "NT-Password", "SSHA2-512-Password", "SSHA2-256-Password", "SSHA-Password"]


def _md4(data):
    """MD4 (RFC 1320). hashlib often lacks MD4 with OpenSSL 3, hence a separate implementation."""
    M = 0xFFFFFFFF
    rl = lambda v, s: ((v << s) | (v >> (32 - s))) & M
    F = lambda x, y, z: (x & y) | (~x & z)
    G = lambda x, y, z: (x & y) | (x & z) | (y & z)
    H = lambda x, y, z: x ^ y ^ z
    msg = bytearray(data) + b"\x80"
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", len(data) * 8)
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    rounds = ((F, range(16), (3, 7, 11, 19), 0),
              (G, (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15), (3, 5, 9, 13), 0x5A827999),
              (H, (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15), 0x6ED9EBA1))
    for i in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[i:i + 64])
        v = list(h)
        for fn, order, shifts, K in rounds:
            for j, k in enumerate(order):
                t = (-j) % 4
                v[t] = rl((v[t] + fn(v[(t + 1) % 4], v[(t + 2) % 4], v[(t + 3) % 4]) + X[k] + K) & M, shifts[j % 4])
        h = [(a + b) & M for a, b in zip(h, v)]
    return struct.pack("<4I", *h)


def hash_password(kind, pw):
    if kind == "Cleartext-Password":
        return pw
    if kind == "NT-Password":
        return _md4(pw.encode("utf-16-le")).hex().upper()
    salt = secrets.token_bytes(8)
    alg = {"SSHA2-512-Password": "sha512", "SSHA2-256-Password": "sha256", "SSHA-Password": "sha1"}.get(kind)
    if not alg:
        raise UserError("Okänd lösenordstyp.")
    return base64.b64encode(hashlib.new(alg, pw.encode() + salt).digest() + salt).decode()


# ─────────────────────────────── Validation ───────────────────────────────

NAME_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,64}$")
ATTR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
TYPE_RE = re.compile(r"^[a-z0-9_-]{1,30}$")
HOST_RE = re.compile(r"^(?=.{1,128}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
CHECK_OPS = ["==", ":=", "+=", "!=", ">", ">=", "<", "<=", "=~", "!~", "=*", "!*"]
REPLY_OPS = ["=", ":=", "+="]
DISABLE = ("Auth-Type", ":=", "Reject")
FALLTHROUGH_NO = ("Fall-Through", ":=", "No")


def txt(col):
    """Column as text, so LIKE also works on inet columns in PostgreSQL."""
    return f"CAST({col} AS TEXT)" if DBT == "postgresql" else col


def clean_name(v, what="Namnet"):
    v = str(v or "").strip()
    if not NAME_RE.match(v):
        raise UserError(f"{what} måste vara 1–64 tecken utan styrtecken.")
    return v


def clean_rows(rows, ops, where):
    out = []
    for i, r in enumerate(rows or [], 1):
        a = str(r.get("attribute", "")).strip()
        o = str(r.get("op", "")).strip()
        v = str(r.get("value", "")).strip()
        if not a and not v:
            continue
        if not ATTR_RE.match(a):
            raise UserError(f"{where}, rad {i}: ogiltigt attributnamn {a!r}.")
        if o not in ops:
            raise UserError(f"{where}, rad {i}: operatorn {o!r} är inte tillåten här ({' '.join(ops)}).")
        if len(v) > 253 or re.search(r"[\x00-\x1f\x7f]", v):
            raise UserError(f"{where}, rad {i}: värdet får vara högst 253 tecken utan styrtecken.")
        if a in PW_ATTRS:
            raise UserError(f"{where}, rad {i}: lösenord anges i lösenordsfältet, inte som attribut.")
        out.append((a, o, v))
    return out


def is_disable(r):
    return r["attribute"] == "Auth-Type" and str(r["value"]).lower() == "reject"


def now_s(delta_hours=0):
    return (datetime.now() - timedelta(hours=delta_hours)).strftime("%Y-%m-%d %H:%M:%S")


# ─────────────────────────────── Audit log ───────────────────────────────

ALOCK = threading.Lock()


def audit(actor, action, target, detail=""):
    line = "\t".join([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), actor, action, target, detail]).replace("\n", " ")
    with ALOCK, open(AUDIT_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def read_audit(lang="sv", limit=400):
    if not os.path.exists(AUDIT_LOG):
        return []
    with open(AUDIT_LOG, encoding="utf-8") as f:
        lines = f.readlines()[-limit:]
    out = []
    for ln in reversed(lines):
        p = ln.rstrip("\n").split("\t") + [""] * 5
        if lang == "en":
            p[2], p[4] = tr_msg(p[2]), tr_audit(p[4])
            p[1] = "local" if p[1] == "lokal" else p[1]
        out.append({"time": p[0], "actor": p[1], "action": p[2], "target": p[3], "detail": p[4]})
    return out


def rows_text(rows):
    return ", ".join(f"{a} {o} {v}" for a, o, v in rows)


# ─────────────────────────────── Users ───────────────────────────────

def user_exists(db, name):
    for t in ("radcheck", "radreply", "radusergroup"):
        if db.val(f"SELECT COUNT(*) FROM {T[t]} WHERE username = ?", [name]):
            return True
    return False


def list_users(q=""):
    like = f"%{q}%"
    users = {}

    def u(n):
        return users.setdefault(n, {"name": n, "pwtype": None, "disabled": False, "check": 0, "reply": 0,
                                    "groups": [], "last_auth": None, "online": 0})
    with Db() as db:
        for r in db.all(f"SELECT username, attribute, value FROM {T['radcheck']} WHERE username LIKE ? ORDER BY id", [like]):
            x = u(r["username"])
            if r["attribute"] in PW_ATTRS:
                x["pwtype"] = r["attribute"]
            elif is_disable(r):
                x["disabled"] = True
            else:
                x["check"] += 1
        for r in db.all(f"SELECT username, COUNT(*) AS n FROM {T['radreply']} WHERE username LIKE ? GROUP BY username", [like]):
            u(r["username"])["reply"] = r["n"]
        for r in db.all(f"SELECT username, groupname FROM {T['radusergroup']} WHERE username LIKE ? ORDER BY priority", [like]):
            u(r["username"])["groups"].append(r["groupname"])
    for r in optional(lambda d: d.all(f"SELECT username, MAX(authdate) AS t FROM {T['radpostauth']} WHERE username LIKE ? GROUP BY username", [like]), []):
        if r["username"] in users:
            users[r["username"]]["last_auth"] = r["t"]
    for r in optional(lambda d: d.all(f"SELECT username, COUNT(*) AS n FROM {T['radacct']} WHERE acctstoptime IS NULL AND username LIKE ? GROUP BY username", [like]), []):
        if r["username"] in users:
            users[r["username"]]["online"] = r["n"]
    if has_col("userinfo", "username"):
        for r in optional(lambda d: d.all(f"SELECT username, fullname, department FROM {T['userinfo']}"), []) or []:
            if r["username"] in users:
                users[r["username"]]["fullname"] = r["fullname"] or ""
                users[r["username"]]["department"] = r["department"] or ""
    users.pop(DEFAULT_PROFILE, None)
    return sorted(users.values(), key=lambda x: x["name"].lower())


def get_user(name):
    with Db() as db:
        chk = db.all(f"SELECT attribute, op, value FROM {T['radcheck']} WHERE username = ? ORDER BY id", [name])
        rep = db.all(f"SELECT attribute, op, value FROM {T['radreply']} WHERE username = ? ORDER BY id", [name])
        grp = db.all(f"SELECT groupname, priority FROM {T['radusergroup']} WHERE username = ? ORDER BY priority", [name])
    if not (chk or rep or grp):
        raise UserError(f"Användaren {name!r} finns inte.")
    pw = next((r for r in chk if r["attribute"] in PW_ATTRS), None)
    disabled = any(is_disable(r) for r in chk)
    if disabled:
        rep = [r for r in rep if not (r["attribute"] == "Fall-Through" and str(r["value"]).lower() == "no")]
    auth = optional(lambda d: d.all(f"SELECT reply, authdate FROM {T['radpostauth']} WHERE username = ? ORDER BY id DESC LIMIT 10", [name]), None)
    sess = optional(lambda d: d.all(
        f"SELECT radacctid, nasipaddress, nasportid, framedipaddress, callingstationid, acctstarttime, acctstoptime, "
        f"acctsessiontime, acctinputoctets, acctoutputoctets, acctterminatecause FROM {T['radacct']} "
        f"WHERE username = ? ORDER BY radacctid DESC LIMIT 10", [name]), None)
    info_on = has_col("userinfo", "username")
    info = optional(lambda d: d.one(f"SELECT fullname, email, phone, department, comment, createdate, updatedate "
                                    f"FROM {T['userinfo']} WHERE username = ?", [name]), None) if info_on else None
    return {
        "name": name, "info": info, "infoTable": info_on,
        "password": {"type": pw["attribute"], "value": pw["value"] if pw["attribute"] == "Cleartext-Password" else None} if pw else None,
        "disabled": disabled,
        "check": [r for r in chk if r["attribute"] not in PW_ATTRS and not is_disable(r)],
        "reply": rep, "groups": grp, "auth": auth, "sessions": sess,
    }


def save_user(d, actor):
    name = clean_name(d.get("name"), "Användarnamnet")
    orig = d.get("original")
    orig = clean_name(orig) if orig else None
    if name == DEFAULT_PROFILE:
        raise UserError(f"Namnet {name!r} är reserverat för standardregeln.")
    check = clean_rows(d.get("check"), CHECK_OPS, "Kontrollattribut")
    reply = clean_rows(d.get("reply"), REPLY_OPS, "Svarsattribut")
    groups = []
    for g in d.get("groups") or []:
        gn = clean_name(g.get("groupname"), "Gruppnamnet")
        try:
            pr = int(g.get("priority", 1))
        except (TypeError, ValueError):
            raise UserError(f"Prioriteten för {gn} måste vara ett heltal.")
        if gn == DEFAULT_PROFILE_GROUP:
            raise UserError(f"Gruppen {gn!r} är reserverad för standardregeln.")
        if gn not in [x[0] for x in groups]:
            groups.append((gn, pr))
    pw = d.get("password") or ""
    pwtype = d.get("password_type") or DEFAULT_PASSWORD_TYPE
    if pwtype not in PW_CREATE:
        raise UserError("Okänd lösenordstyp.")
    if len(pw) > 128:
        raise UserError("Lösenordet får vara högst 128 tecken.")
    info = None
    if isinstance(d.get("info"), dict) and has_col("userinfo", "username"):
        lim = {"fullname": 128, "email": 128, "phone": 32, "department": 64, "comment": 253}
        info = {}
        for k, mx in lim.items():
            v = str(d["info"].get(k) or "").strip()
            if len(v) > mx or re.search(r"[\x00-\x1f\x7f]", v):
                raise UserError(f"Fältet {k} får vara högst {mx} tecken utan styrtecken.")
            info[k] = v
        if info["email"] and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", info["email"]):
            raise UserError("E-postadressen ser inte giltig ut.")
    with Db() as db:
        if (orig is None or orig != name) and user_exists(db, name):
            raise UserError(f"Det finns redan en användare som heter {name!r}.")
        if orig and not user_exists(db, orig):
            raise UserError(f"Användaren {orig!r} finns inte längre.")
        old_pw = []
        if orig:
            old_pw = [(r["attribute"], r["op"], r["value"]) for r in db.all(
                f"SELECT attribute, op, value FROM {T['radcheck']} WHERE username = ? ORDER BY id", [orig]) if r["attribute"] in PW_ATTRS]
        if pw:
            pw_rows, pw_note = [(pwtype, ":=", hash_password(pwtype, pw))], f"lösenord satt ({pwtype})"
        elif d.get("remove_password"):
            pw_rows, pw_note = [], "lösenord borttaget" if old_pw else ""
        else:
            pw_rows, pw_note = old_pw, ""
        if not (pw_rows or check or reply or groups or d.get("disabled")):
            raise UserError("Användaren behöver minst ett lösenord, en grupp eller ett attribut för att sparas.")
        all_check = pw_rows + check + ([DISABLE] if d.get("disabled") else [])
        if d.get("disabled") and not any(a == "Fall-Through" for a, _, _ in reply):
            reply = reply + [FALLTHROUGH_NO]
        for n in {name, orig} - {None}:
            for t in ("radcheck", "radreply", "radusergroup"):
                db.run(f"DELETE FROM {T[t]} WHERE username = ?", [n])
        for a, o, v in all_check:
            db.run(f"INSERT INTO {T['radcheck']} (username, attribute, op, value) VALUES (?, ?, ?, ?)", [name, a, o, v])
        for a, o, v in reply:
            db.run(f"INSERT INTO {T['radreply']} (username, attribute, op, value) VALUES (?, ?, ?, ?)", [name, a, o, v])
        for g, p in groups:
            db.run(f"INSERT INTO {T['radusergroup']} (username, groupname, priority) VALUES (?, ?, ?)", [name, g, p])
        if info is not None:
            old = db.one(f"SELECT createdate FROM {T['userinfo']} WHERE username = ?", [orig or name])
            for n in {name, orig} - {None}:
                db.run(f"DELETE FROM {T['userinfo']} WHERE username = ?", [n])
            if any(info.values()) or old:
                db.run(f"INSERT INTO {T['userinfo']} (username, fullname, email, phone, department, comment, createdate, updatedate) "
                       f"VALUES (?, ?, ?, ?, ?, ?, ?, ?)", [name, info["fullname"], info["email"], info["phone"], info["department"],
                                                           info["comment"], (old or {}).get("createdate") or now_s(), now_s()])
        elif orig and orig != name and has_col("userinfo", "username"):
            db.run(f"UPDATE {T['userinfo']} SET username = ? WHERE username = ?", [name, orig])
    parts = [p for p in [
        f"omdöpt från {orig}" if orig and orig != name else "",
        pw_note, "spärrad" if d.get("disabled") else "aktiverad",
        "grupper: " + ", ".join(g for g, _ in groups) if groups else "",
        "kontroll: " + rows_text(check) if check else "", "svar: " + rows_text(reply) if reply else ""] if p]
    audit(actor, "användare uppdaterad" if orig else "användare skapad", name, "; ".join(parts))
    return name


def delete_user(d, actor):
    name = clean_name(d.get("name"))
    with Db() as db:
        n = sum(db.run(f"DELETE FROM {T[t]} WHERE username = ?", [name]) for t in ("radcheck", "radreply", "radusergroup"))
        if n and has_col("userinfo", "username"):
            db.run(f"DELETE FROM {T['userinfo']} WHERE username = ?", [name])
    if not n:
        raise UserError(f"Användaren {name!r} finns inte.")
    audit(actor, "användare borttagen", name)


# ─────────────────────────────── Groups ───────────────────────────────

def list_groups():
    g = {}

    def gg(n):
        return g.setdefault(n, {"name": n, "check": 0, "reply": 0, "members": 0})
    with Db() as db:
        for r in db.all(f"SELECT groupname, COUNT(*) AS n FROM {T['radgroupcheck']} GROUP BY groupname"):
            gg(r["groupname"])["check"] = r["n"]
        for r in db.all(f"SELECT groupname, COUNT(*) AS n FROM {T['radgroupreply']} GROUP BY groupname"):
            gg(r["groupname"])["reply"] = r["n"]
        for r in db.all(f"SELECT groupname, COUNT(*) AS n FROM {T['radusergroup']} GROUP BY groupname"):
            gg(r["groupname"])["members"] = r["n"]
    g.pop(DEFAULT_PROFILE_GROUP, None)
    return sorted(g.values(), key=lambda x: x["name"].lower())


def get_group(name):
    with Db() as db:
        chk = db.all(f"SELECT attribute, op, value FROM {T['radgroupcheck']} WHERE groupname = ? ORDER BY id", [name])
        rep = db.all(f"SELECT attribute, op, value FROM {T['radgroupreply']} WHERE groupname = ? ORDER BY id", [name])
        mem = db.all(f"SELECT username, priority FROM {T['radusergroup']} WHERE groupname = ? ORDER BY username", [name])
    if not (chk or rep or mem):
        raise UserError(f"Gruppen {name!r} finns inte.")
    return {"name": name, "check": chk, "reply": rep, "members": mem}


def group_exists(db, name):
    return any(db.val(f"SELECT COUNT(*) FROM {T[t]} WHERE groupname = ?", [name])
               for t in ("radgroupcheck", "radgroupreply", "radusergroup"))


def save_group(d, actor):
    name = clean_name(d.get("name"), "Gruppnamnet")
    orig = d.get("original")
    orig = clean_name(orig) if orig else None
    if name == DEFAULT_PROFILE_GROUP:
        raise UserError(f"Gruppen {name!r} är reserverad för standardregeln. Ändra den under Standardregel.")
    check = clean_rows(d.get("check"), CHECK_OPS, "Kontrollattribut")
    reply = clean_rows(d.get("reply"), REPLY_OPS, "Svarsattribut")
    members = []
    for m in d.get("members") or []:
        un = clean_name(m.get("username"), "Användarnamnet")
        if un == DEFAULT_PROFILE:
            raise UserError(f"{un!r} hanteras av standardregeln.")
        try:
            pr = int(m.get("priority", 1))
        except (TypeError, ValueError):
            raise UserError(f"Prioriteten för {un} måste vara ett heltal.")
        if un not in [x[0] for x in members]:
            members.append((un, pr))
    if not (check or reply or members):
        raise UserError("En grupp utan attribut och medlemmar sparas inte i FreeRADIUS. Lägg till minst ett attribut eller en medlem.")
    with Db() as db:
        if (orig is None or orig != name) and group_exists(db, name):
            raise UserError(f"Det finns redan en grupp som heter {name!r}. Öppna den i listan för att ändra den.")
        for n in {name, orig} - {None}:
            for t in ("radgroupcheck", "radgroupreply", "radusergroup"):
                db.run(f"DELETE FROM {T[t]} WHERE groupname = ?", [n])
        for a, o, v in check:
            db.run(f"INSERT INTO {T['radgroupcheck']} (groupname, attribute, op, value) VALUES (?, ?, ?, ?)", [name, a, o, v])
        for a, o, v in reply:
            db.run(f"INSERT INTO {T['radgroupreply']} (groupname, attribute, op, value) VALUES (?, ?, ?, ?)", [name, a, o, v])
        for un, p in members:
            db.run(f"INSERT INTO {T['radusergroup']} (username, groupname, priority) VALUES (?, ?, ?)", [un, name, p])
    parts = [p for p in [f"omdöpt från {orig}" if orig and orig != name else "",
                         f"{len(members)} medlemmar", "kontroll: " + rows_text(check) if check else "",
                         "svar: " + rows_text(reply) if reply else ""] if p]
    audit(actor, "grupp uppdaterad" if orig else "grupp skapad", name, "; ".join(parts))
    return name


def delete_group(d, actor):
    name = clean_name(d.get("name"))
    if name == DEFAULT_PROFILE_GROUP:
        raise UserError("Standardregeln tas bort genom att stänga av den under Standardregel.")
    with Db() as db:
        n = sum(db.run(f"DELETE FROM {T[t]} WHERE groupname = ?", [name]) for t in ("radgroupcheck", "radgroupreply", "radusergroup"))
    if not n:
        raise UserError(f"Gruppen {name!r} finns inte.")
    audit(actor, "grupp borttagen", name)


# ─────────────────────────────── NAS clients ───────────────────────────────

def list_nas():
    with Db() as db:
        return db.all(f"SELECT id, nasname, shortname, type, ports, secret, server, community, description FROM {T['nas']} ORDER BY nasname")


def save_nas(d, actor):
    nasname = str(d.get("nasname", "")).strip()
    try:
        ipaddress.ip_network(nasname, strict=False)
    except ValueError:
        if not HOST_RE.match(nasname):
            raise UserError("Adressen måste vara en IP-adress, ett nät (t.ex. 10.0.0.0/24) eller ett värdnamn.")
    short = str(d.get("shortname", "")).strip()
    if not re.fullmatch(r"[\w.-]{1,32}", short):
        raise UserError("Kortnamnet måste vara 1–32 tecken (bokstäver, siffror, punkt, bindestreck, understreck).")
    typ = str(d.get("type") or DEFAULT_NAS_TYPE).strip()
    if not TYPE_RE.match(typ):
        raise UserError("Ogiltig NAS-typ.")
    secret = str(d.get("secret", ""))
    if not (1 <= len(secret) <= 60) or re.search(r"[\x00-\x20\x7f\"]", secret):
        raise UserError("Den delade hemligheten måste vara 1–60 tecken utan mellanslag och citattecken.")
    ports = str(d.get("ports") or "").strip()
    if ports and not ports.isdigit():
        raise UserError("Portar måste vara ett heltal.")
    ports = int(ports) if ports else None
    desc = str(d.get("description") or "")[:200]
    server = str(d.get("server") or "").strip()[:64] or None
    community = str(d.get("community") or "").strip()[:50] or None
    nid = d.get("id")
    with Db() as db:
        dup = db.one(f"SELECT id FROM {T['nas']} WHERE nasname = ?", [nasname])
        if dup and str(dup["id"]) != str(nid or ""):
            raise UserError(f"Det finns redan en NAS-klient med adressen {nasname}.")
        if nid:
            n = db.run(f"UPDATE {T['nas']} SET nasname=?, shortname=?, type=?, ports=?, secret=?, server=?, community=?, description=? WHERE id=?",
                       [nasname, short, typ, ports, secret, server, community, desc, int(nid)])
            if not n:
                raise UserError("NAS-klienten finns inte längre.")
        else:
            db.run(f"INSERT INTO {T['nas']} (nasname, shortname, type, ports, secret, server, community, description) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                   [nasname, short, typ, ports, secret, server, community, desc])
    audit(actor, "NAS uppdaterad" if nid else "NAS skapad", nasname, f"kortnamn {short}, typ {typ}")


def delete_nas(d, actor):
    with Db() as db:
        r = db.one(f"SELECT nasname FROM {T['nas']} WHERE id = ?", [int(d.get("id", 0))])
        if not r:
            raise UserError("NAS-klienten finns inte.")
        db.run(f"DELETE FROM {T['nas']} WHERE id = ?", [int(d["id"])])
    audit(actor, "NAS borttagen", r["nasname"])


# ─────────────────────────────── Sessions and log ───────────────────────────────

RANGES = {  # range: (hours back, bar width in seconds)
    "1h": (1, 300), "24h": (24, 3600), "7d": (168, 21600),
    "30d": (720, 86400), "90d": (2160, 86400), "365d": (8760, 604800),
}
HOURS = {"24h": 24, "7d": 168, "30d": 720, "90d": 2160, "365d": 8760, "all": 0}


def tz_offset():
    return int(datetime.now().astimezone().utcoffset().total_seconds())


def bucket_expr(col):
    """SQL expression for time buckets (epoch + time zone) / width. Parameters: time zone offset, width."""
    if DBT == "sqlite":
        return f"((CAST(strftime('%s', {col}, 'utc') AS INTEGER) + ?) / ?)"
    if DBT == "mysql":
        return f"FLOOR((UNIX_TIMESTAMP({col}) + ?) / ?)"
    return f"FLOOR((CAST(EXTRACT(EPOCH FROM {col}) AS BIGINT) + ?) / ?)"


def _int(v, default, lo, hi):
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def paged(db, base_sql, where, args, order, qs):
    """Runs a paged query. Returns rows, total count and page information."""
    w = (" WHERE " + " AND ".join(where)) if where else ""
    total = db.val(f"SELECT COUNT(*) FROM ({base_sql}{w}) x", args) or 0
    size = _int(qs.get("size"), 25, 5, 200)
    pages = max(1, -(-total // size))
    page = _int(qs.get("page"), 1, 1, pages)
    rows = db.all(f"{base_sql}{w} ORDER BY {order} LIMIT ? OFFSET ?", args + [size, (page - 1) * size])
    return {"rows": rows, "total": total, "page": page, "pages": pages, "size": size}


_COLS = {}


def has_col(tkey, col):
    """Does the column exist? The result is cached for one minute."""
    v = _COLS.get((tkey, col))
    if v and time.time() - v[1] < 60:
        return v[0]
    ok = bool(optional(lambda d: d.all(f"SELECT {col} FROM {T[tkey]} WHERE 1 = 0") is not None, False))
    _COLS[(tkey, col)] = (ok, time.time())
    return ok


def nasid_resolver():
    """Returns a function that finds the NAS-Identifier for a radacct row: the column, COA_NAS_IDENTIFIERS or the nas table."""
    short = {}
    if COA_NAS_ID_FROM_SHORTNAME:
        for r in optional(lambda d: d.all(f"SELECT nasname, shortname FROM {T['nas']}"), []) or []:
            short[str(r["nasname"]).strip()] = (r["shortname"] or "").strip()

    def res(row):
        v = str(row.get("nasidentifier") or "").strip()
        if v:
            return v, "radacct"
        ip = str(row.get("nasipaddress") or "").split("/")[0]
        if COA_NAS_IDENTIFIERS.get(ip):
            return COA_NAS_IDENTIFIERS[ip], "COA_NAS_IDENTIFIERS"
        if short.get(ip):
            return short[ip], "nas-tabellen"
        return None, None
    return res


def nasid_alter(dialect=None):
    dialect = dialect or DBT
    a = T["radacct"]
    return {"mysql": f"ALTER TABLE `{a}` ADD COLUMN nasidentifier varchar(64) NOT NULL default '' AFTER nasipaddress;",
            "postgresql": f"ALTER TABLE {a} ADD COLUMN IF NOT EXISTS nasidentifier text;",
            "sqlite": f"ALTER TABLE {a} ADD COLUMN nasidentifier varchar(64) NOT NULL default '';"}[dialect]


def nasid_unlang():
    return ("# sites-enabled/default, i sektionen accounting { ... } direkt efter raden \"sql\"\n"
            "if (&NAS-Identifier && (&Acct-Status-Type == Start || &Acct-Status-Type == Interim-Update)) {\n"
            "    update control {\n"
            f"        &Tmp-String-9 := \"%{{sql:UPDATE {T['radacct']} SET nasidentifier = '%{{NAS-Identifier}}' "
            "WHERE acctuniqueid = '%{Acct-Unique-Session-Id}'}\"\n"
            "    }\n}")


def list_sessions(qs):
    nid = ", nasidentifier" if has_col("radacct", "nasidentifier") else ""
    base = (f"SELECT radacctid, acctsessionid, username, nasipaddress{nid}, nasportid, framedipaddress, callingstationid, acctstarttime, "
            f"acctupdatetime, acctstoptime, acctsessiontime, acctinputoctets, acctoutputoctets, acctterminatecause FROM {T['radacct']}")
    where, args = [], []
    if qs.get("user"):
        where.append("username = ?")
        args.append(qs["user"])
    elif qs.get("q"):
        where.append(f"(username LIKE ? OR callingstationid LIKE ? OR {txt('framedipaddress')} LIKE ? OR {txt('nasipaddress')} LIKE ?)")
        args += [f"%{qs['q']}%"] * 4
    if qs.get("active") == "1":
        where.append("acctstoptime IS NULL")
    else:
        h = HOURS.get(qs.get("hours", "all"), 0)
        if h:
            where.append("acctstarttime >= ?")
            args.append(now_s(h))
    with Db() as db:
        out = paged(db, base, where, args, "radacctid DESC", qs)
    res = nasid_resolver()
    for row in out["rows"]:
        row["nasid"], row["nasidFrom"] = res(row)
    return out


def close_session(d, actor):
    with Db() as db:
        r = db.one(f"SELECT username, nasipaddress FROM {T['radacct']} WHERE radacctid = ? AND acctstoptime IS NULL", [int(d.get("id", 0))])
        if not r:
            raise UserError("Sessionen är redan avslutad eller finns inte.")
        db.run(f"UPDATE {T['radacct']} SET acctstoptime = ?, acctterminatecause = ? WHERE radacctid = ?",
               [now_s(), "Admin-Reset", int(d["id"])])
    audit(actor, "session stängd", r["username"], f"radacctid {d['id']}, NAS {r['nasipaddress']}")


def list_postauth(qs):
    base = f"SELECT id, username, reply, authdate FROM {T['radpostauth']}"
    where, args = [], []
    if qs.get("user"):
        where.append("username = ?")
        args.append(qs["user"])
    elif qs.get("q"):
        where.append("username LIKE ?")
        args.append(f"%{qs['q']}%")
    if qs.get("reply") in ("Access-Accept", "Access-Reject"):
        where.append("reply = ?")
        args.append(qs["reply"])
    h = HOURS.get(qs.get("hours", "all"), 0)
    if h:
        where.append("authdate >= ?")
        args.append(now_s(h))
    with Db() as db:
        return paged(db, base, where, args, "id DESC", qs)


def overview(rng="24h"):
    rng = rng if rng in RANGES else "24h"
    hours, size = RANGES[rng]
    since, off = now_s(hours), tz_offset()
    with Db() as db:
        users = db.val(f"SELECT COUNT(*) FROM (SELECT username FROM {T['radcheck']} UNION SELECT username FROM {T['radreply']} "
                       f"UNION SELECT username FROM {T['radusergroup']}) u WHERE username <> ?", [DEFAULT_PROFILE])
        disabled = db.val(f"SELECT COUNT(DISTINCT username) FROM {T['radcheck']} WHERE attribute = 'Auth-Type' AND value = 'Reject'")
        groups = db.val(f"SELECT COUNT(*) FROM (SELECT groupname FROM {T['radgroupcheck']} UNION SELECT groupname FROM {T['radgroupreply']} "
                        f"UNION SELECT groupname FROM {T['radusergroup']}) g WHERE groupname <> ?", [DEFAULT_PROFILE_GROUP])
    nas = optional(lambda d: d.val(f"SELECT COUNT(*) FROM {T['nas']}"))
    online = optional(lambda d: d.val(f"SELECT COUNT(*) FROM {T['radacct']} WHERE acctstoptime IS NULL"))
    pa = T["radpostauth"]

    def auth(d):
        res = {r["reply"]: r["n"] for r in d.all(f"SELECT reply, COUNT(*) AS n FROM {pa} WHERE authdate >= ? GROUP BY reply", [since])}
        uniq = d.val(f"SELECT COUNT(DISTINCT username) FROM {pa} WHERE authdate >= ? AND reply = 'Access-Accept'", [since])
        rows = d.all(f"SELECT {bucket_expr('authdate')} AS b, reply, COUNT(*) AS n FROM {pa} WHERE authdate >= ? GROUP BY 1, 2",
                     [off, size, since])
        top_rej = d.all(f"SELECT username, COUNT(*) AS n FROM {pa} WHERE authdate >= ? AND reply = 'Access-Reject' "
                        f"GROUP BY username ORDER BY n DESC LIMIT 8", [since])
        top_acc = d.all(f"SELECT username, COUNT(*) AS n FROM {pa} WHERE authdate >= ? AND reply = 'Access-Accept' "
                        f"GROUP BY username ORDER BY n DESC LIMIT 8", [since])
        now_e = time.time()
        first, last = int((now_e - hours * 3600 + off) // size), int((now_e + off) // size)
        buckets = {b: {"t": (b * size - off) * 1000, "accept": 0, "reject": 0} for b in range(first, last + 1)}
        for r in rows:
            b = int(r["b"])
            if b in buckets and r["reply"] in ("Access-Accept", "Access-Reject"):
                buckets[b]["accept" if r["reply"] == "Access-Accept" else "reject"] += int(r["n"])
        return {"accept": res.get("Access-Accept", 0), "reject": res.get("Access-Reject", 0), "unique": uniq,
                "series": [buckets[k] for k in sorted(buckets)], "topReject": top_rej, "topAccept": top_acc}

    def acct(d):
        r = d.one(f"SELECT COUNT(*) AS n, SUM(acctinputoctets) AS i, SUM(acctoutputoctets) AS o, AVG(acctsessiontime) AS a, "
                  f"COUNT(DISTINCT callingstationid) AS dev FROM {T['radacct']} WHERE acctstarttime >= ?", [since])
        return {"sessions": r["n"], "in": r["i"] or 0, "out": r["o"] or 0, "avg": r["a"], "devices": r["dev"]}

    catch = optional(lambda d: d.val(f"SELECT COUNT(*) FROM {T['radusergroup']} WHERE username = ? AND groupname = ?",
                                     [DEFAULT_PROFILE, DEFAULT_PROFILE_GROUP]))
    return {"catchall": bool(catch), "range": rng, "bucket": size, "users": users, "disabled": disabled, "groups": groups, "nas": nas, "online": online,
            "auth": optional(auth), "acct": optional(acct),
            "recent": optional(lambda d: d.all(f"SELECT id, username, reply, authdate FROM {pa} ORDER BY id DESC LIMIT 12"))}


# ─────────────────────────────── Database schema ───────────────────────────────

def _idx(table, suffix):
    return re.sub(r"\W", "_", f"{table}_{suffix}")


def _schema_core(dialect):
    """CREATE TABLE statements following the FreeRADIUS 3.x schemas, with table names from TABLES."""
    t = T
    if dialect == "mysql":
        attr_tbl = lambda name, key, op: (
            f"CREATE TABLE IF NOT EXISTS `{name}` (\n"
            f"  id int(11) unsigned NOT NULL auto_increment,\n"
            f"  {key} varchar(64) NOT NULL default '',\n"
            f"  attribute varchar(64) NOT NULL default '',\n"
            f"  op char(2) NOT NULL DEFAULT '{op}',\n"
            f"  value varchar(253) NOT NULL default '',\n"
            f"  PRIMARY KEY (id),\n  KEY {key} ({key}(32))\n) ENGINE=InnoDB;")
        return [
            f"""CREATE TABLE IF NOT EXISTS `{t['radacct']}` (
  radacctid bigint(21) NOT NULL auto_increment,
  acctsessionid varchar(64) NOT NULL default '',
  acctuniqueid varchar(32) NOT NULL default '',
  username varchar(64) NOT NULL default '',
  realm varchar(64) default '',
  nasipaddress varchar(15) NOT NULL default '',
  nasidentifier varchar(64) NOT NULL default '',
  nasportid varchar(32) default NULL,
  nasporttype varchar(32) default NULL,
  acctstarttime datetime NULL default NULL,
  acctupdatetime datetime NULL default NULL,
  acctstoptime datetime NULL default NULL,
  acctinterval int(12) default NULL,
  acctsessiontime int(12) unsigned default NULL,
  acctauthentic varchar(32) default NULL,
  connectinfo_start varchar(128) default NULL,
  connectinfo_stop varchar(128) default NULL,
  acctinputoctets bigint(20) default NULL,
  acctoutputoctets bigint(20) default NULL,
  calledstationid varchar(50) NOT NULL default '',
  callingstationid varchar(50) NOT NULL default '',
  acctterminatecause varchar(32) NOT NULL default '',
  servicetype varchar(32) default NULL,
  framedprotocol varchar(32) default NULL,
  framedipaddress varchar(15) NOT NULL default '',
  framedipv6address varchar(45) NOT NULL default '',
  framedipv6prefix varchar(45) NOT NULL default '',
  framedinterfaceid varchar(44) NOT NULL default '',
  delegatedipv6prefix varchar(45) NOT NULL default '',
  class varchar(64) default NULL,
  PRIMARY KEY (radacctid),
  UNIQUE KEY acctuniqueid (acctuniqueid),
  KEY username (username),
  KEY framedipaddress (framedipaddress),
  KEY framedipv6address (framedipv6address),
  KEY framedipv6prefix (framedipv6prefix),
  KEY framedinterfaceid (framedinterfaceid),
  KEY delegatedipv6prefix (delegatedipv6prefix),
  KEY acctsessionid (acctsessionid),
  KEY acctsessiontime (acctsessiontime),
  KEY acctstarttime (acctstarttime),
  KEY acctinterval (acctinterval),
  KEY acctstoptime (acctstoptime),
  KEY nasipaddress (nasipaddress),
  KEY class (class)
) ENGINE=InnoDB;""",
            attr_tbl(t["radcheck"], "username", "=="),
            attr_tbl(t["radgroupcheck"], "groupname", "=="),
            attr_tbl(t["radgroupreply"], "groupname", "="),
            attr_tbl(t["radreply"], "username", "="),
            f"""CREATE TABLE IF NOT EXISTS `{t['radusergroup']}` (
  id int(11) unsigned NOT NULL auto_increment,
  username varchar(64) NOT NULL default '',
  groupname varchar(64) NOT NULL default '',
  priority int(11) NOT NULL default '1',
  PRIMARY KEY (id),
  KEY username (username(32))
) ENGINE=InnoDB;""",
            f"""CREATE TABLE IF NOT EXISTS `{t['radpostauth']}` (
  id int(11) NOT NULL auto_increment,
  username varchar(64) NOT NULL default '',
  pass varchar(64) NOT NULL default '',
  reply varchar(32) NOT NULL default '',
  authdate timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  class varchar(64) default NULL,
  PRIMARY KEY (id),
  KEY username (username),
  KEY authdate (authdate),
  KEY class (class)
) ENGINE=InnoDB;""",
            f"""CREATE TABLE IF NOT EXISTS `{t['nas']}` (
  id int(10) NOT NULL auto_increment,
  nasname varchar(128) NOT NULL,
  shortname varchar(32),
  type varchar(30) DEFAULT 'other',
  ports int(5),
  secret varchar(60) DEFAULT 'secret' NOT NULL,
  server varchar(64),
  community varchar(50),
  description varchar(200) DEFAULT 'RADIUS Client',
  require_ma varchar(4) DEFAULT 'auto',
  limit_proxy_state varchar(4) DEFAULT 'auto',
  PRIMARY KEY (id),
  KEY nasname (nasname)
) ENGINE=InnoDB;"""]
    if dialect == "postgresql":
        attr_tbl = lambda name, key, op: (
            f"CREATE TABLE IF NOT EXISTS {name} (\n"
            f"  id serial PRIMARY KEY,\n  {key} text NOT NULL DEFAULT '',\n  attribute text NOT NULL DEFAULT '',\n"
            f"  op varchar(2) NOT NULL DEFAULT '{op}',\n  value text NOT NULL DEFAULT ''\n);\n"
            f"CREATE INDEX IF NOT EXISTS {_idx(name, key + '_idx')} ON {name} ({key}, attribute);")
        a, p = t["radacct"], t["radpostauth"]
        return [
            f"""CREATE TABLE IF NOT EXISTS {a} (
  radacctid bigserial PRIMARY KEY,
  acctsessionid text NOT NULL,
  acctuniqueid text NOT NULL UNIQUE,
  username text,
  realm text,
  nasipaddress inet NOT NULL,
  nasidentifier text,
  nasportid text,
  nasporttype text,
  acctstarttime timestamp with time zone,
  acctupdatetime timestamp with time zone,
  acctstoptime timestamp with time zone,
  acctinterval bigint,
  acctsessiontime bigint,
  acctauthentic text,
  connectinfo_start text,
  connectinfo_stop text,
  acctinputoctets bigint,
  acctoutputoctets bigint,
  calledstationid text,
  callingstationid text,
  acctterminatecause text,
  servicetype text,
  framedprotocol text,
  framedipaddress inet,
  framedipv6address inet,
  framedipv6prefix inet,
  framedinterfaceid text,
  delegatedipv6prefix inet,
  class text
);
CREATE INDEX IF NOT EXISTS {_idx(a, 'active_session_idx')} ON {a} (acctuniqueid) WHERE acctstoptime IS NULL;
CREATE INDEX IF NOT EXISTS {_idx(a, 'bulk_close')} ON {a} (nasipaddress, acctstarttime) WHERE acctstoptime IS NULL;
CREATE INDEX IF NOT EXISTS {_idx(a, 'start_user_idx')} ON {a} (acctstarttime, username);
CREATE INDEX IF NOT EXISTS {_idx(a, 'username_idx')} ON {a} (username);
CREATE INDEX IF NOT EXISTS {_idx(a, 'class_idx')} ON {a} (class);""",
            attr_tbl(t["radcheck"], "username", "=="),
            attr_tbl(t["radgroupcheck"], "groupname", "=="),
            attr_tbl(t["radgroupreply"], "groupname", "="),
            attr_tbl(t["radreply"], "username", "="),
            f"""CREATE TABLE IF NOT EXISTS {t['radusergroup']} (
  id serial PRIMARY KEY,
  username text NOT NULL DEFAULT '',
  groupname text NOT NULL DEFAULT '',
  priority integer NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS {_idx(t['radusergroup'], 'username_idx')} ON {t['radusergroup']} (username);""",
            f"""CREATE TABLE IF NOT EXISTS {p} (
  id bigserial PRIMARY KEY,
  username text NOT NULL,
  pass text,
  reply text,
  calledstationid text,
  callingstationid text,
  authdate timestamp with time zone NOT NULL DEFAULT now(),
  class text
);
CREATE INDEX IF NOT EXISTS {_idx(p, 'username_idx')} ON {p} (username);
CREATE INDEX IF NOT EXISTS {_idx(p, 'authdate_idx')} ON {p} (authdate);
CREATE INDEX IF NOT EXISTS {_idx(p, 'class_idx')} ON {p} (class);""",
            f"""CREATE TABLE IF NOT EXISTS {t['nas']} (
  id serial PRIMARY KEY,
  nasname text NOT NULL,
  shortname text NOT NULL,
  type text NOT NULL DEFAULT 'other',
  ports integer,
  secret text NOT NULL,
  server text,
  community text,
  description text,
  require_ma text NOT NULL DEFAULT 'auto',
  limit_proxy_state text NOT NULL DEFAULT 'auto'
);
CREATE INDEX IF NOT EXISTS {_idx(t['nas'], 'nasname_idx')} ON {t['nas']} (nasname);"""]
    # sqlite
    attr_tbl = lambda name, key, op: (
        f"CREATE TABLE IF NOT EXISTS {name} (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  {key} varchar(64) NOT NULL default '',\n"
        f"  attribute varchar(64) NOT NULL default '',\n  op char(2) NOT NULL DEFAULT '{op}',\n  value varchar(253) NOT NULL default ''\n);\n"
        f"CREATE INDEX IF NOT EXISTS {_idx(name, key)} ON {name} ({key});")
    a, p = t["radacct"], t["radpostauth"]
    return [
        f"""CREATE TABLE IF NOT EXISTS {a} (
  radacctid INTEGER PRIMARY KEY AUTOINCREMENT,
  acctsessionid varchar(64) NOT NULL default '',
  acctuniqueid varchar(32) NOT NULL default '',
  username varchar(64) NOT NULL default '',
  realm varchar(64) default '',
  nasipaddress varchar(15) NOT NULL default '',
  nasidentifier varchar(64) NOT NULL default '',
  nasportid varchar(32) default NULL,
  nasporttype varchar(32) default NULL,
  acctstarttime datetime NULL default NULL,
  acctupdatetime datetime NULL default NULL,
  acctstoptime datetime NULL default NULL,
  acctinterval int(12) default NULL,
  acctsessiontime int(12) default NULL,
  acctauthentic varchar(32) default NULL,
  connectinfo_start varchar(128) default NULL,
  connectinfo_stop varchar(128) default NULL,
  acctinputoctets bigint(20) default NULL,
  acctoutputoctets bigint(20) default NULL,
  calledstationid varchar(50) NOT NULL default '',
  callingstationid varchar(50) NOT NULL default '',
  acctterminatecause varchar(32) NOT NULL default '',
  servicetype varchar(32) default NULL,
  framedprotocol varchar(32) default NULL,
  framedipaddress varchar(15) NOT NULL default '',
  framedipv6address varchar(45) NOT NULL default '',
  framedipv6prefix varchar(45) NOT NULL default '',
  framedinterfaceid varchar(44) NOT NULL default '',
  delegatedipv6prefix varchar(45) NOT NULL default '',
  class varchar(64) default NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS {_idx(a, 'acctuniqueid')} ON {a} (acctuniqueid);
CREATE INDEX IF NOT EXISTS {_idx(a, 'username')} ON {a} (username);
CREATE INDEX IF NOT EXISTS {_idx(a, 'acctsessionid')} ON {a} (acctsessionid);
CREATE INDEX IF NOT EXISTS {_idx(a, 'acctstarttime')} ON {a} (acctstarttime);
CREATE INDEX IF NOT EXISTS {_idx(a, 'acctstoptime')} ON {a} (acctstoptime);
CREATE INDEX IF NOT EXISTS {_idx(a, 'nasipaddress')} ON {a} (nasipaddress);""",
        attr_tbl(t["radcheck"], "username", "=="),
        attr_tbl(t["radgroupcheck"], "groupname", "=="),
        attr_tbl(t["radgroupreply"], "groupname", "="),
        attr_tbl(t["radreply"], "username", "="),
        f"""CREATE TABLE IF NOT EXISTS {t['radusergroup']} (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username varchar(64) NOT NULL default '',
  groupname varchar(64) NOT NULL default '',
  priority int(11) NOT NULL default '1'
);
CREATE INDEX IF NOT EXISTS {_idx(t['radusergroup'], 'username')} ON {t['radusergroup']} (username);""",
        f"""CREATE TABLE IF NOT EXISTS {p} (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username varchar(64) NOT NULL default '',
  pass varchar(64) NOT NULL default '',
  reply varchar(32) NOT NULL default '',
  authdate timestamp NOT NULL,
  class varchar(64) default NULL
);
CREATE INDEX IF NOT EXISTS {_idx(p, 'username')} ON {p} (username);
CREATE INDEX IF NOT EXISTS {_idx(p, 'authdate')} ON {p} (authdate);""",
        f"""CREATE TABLE IF NOT EXISTS {t['nas']} (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nasname varchar(128) NOT NULL,
  shortname varchar(32),
  type varchar(30) DEFAULT 'other',
  ports int(5),
  secret varchar(60) DEFAULT 'secret' NOT NULL,
  server varchar(64),
  community varchar(50),
  description varchar(200) DEFAULT 'RADIUS Client',
  require_ma varchar(4) DEFAULT 'auto',
  limit_proxy_state varchar(4) DEFAULT 'auto'
);
CREATE INDEX IF NOT EXISTS {_idx(t['nas'], 'nasname')} ON {t['nas']} (nasname);"""]


GUIDE_DEFAULTS = {
    "db": DBT, "os": "rhel" if "raddb" in FR_CONF_DIR else "debian",
    "create": 1, "drop": 0, "sample": 0,
    "nasdb": 1, "acct": 1, "postauth": 1, "simul": 0, "catchall": 0,
    "eaptls": 1, "peap": 1, "crl": 1 if EAP_CRL_DIR else 0,
    "vendor": "cisco", "coa": 1, "nasid": 0, "radip": "10.0.0.10",
    "service": 1, "https": 0,
    "userinfo": 1, "nopass": 1, "macnorm": 1, "cleanup": 0, "keepdays": "180", "tls13": 0,
}


def guide_opts(qs=None):
    """Choices from the Database tab. Unknown or invalid values are replaced with the default."""
    o = dict(GUIDE_DEFAULTS)
    for k, v in (qs or {}).items():
        if k not in o:
            continue
        if isinstance(o[k], int):
            o[k] = 1 if str(v).lower() in ("1", "true", "on", "yes") else 0
        else:
            o[k] = str(v).strip()
    if o["db"] not in ("mysql", "postgresql", "sqlite"):
        o["db"] = DBT
    if o["os"] not in ("debian", "rhel"):
        o["os"] = GUIDE_DEFAULTS["os"]
    if o["vendor"] not in ("cisco", "unifi", "both"):
        o["vendor"] = "cisco"
    try:
        ipaddress.ip_address(o["radip"])
    except ValueError:
        o["radip"] = GUIDE_DEFAULTS["radip"]
    try:
        o["keepdays"] = str(max(7, min(3650, int(o["keepdays"]))))
    except ValueError:
        o["keepdays"] = GUIDE_DEFAULTS["keepdays"]
    if not (o["eaptls"] or o["peap"]):
        o["crl"] = o["tls13"] = 0
    if not o["acct"]:
        o["coa"] = o["nasid"] = o["simul"] = 0
    return o


def _schema_userinfo(dialect):
    u = T["userinfo"]
    if dialect == "mysql":
        return f"""CREATE TABLE IF NOT EXISTS `{u}` (
  id int(11) unsigned NOT NULL auto_increment,
  username varchar(64) NOT NULL default '',
  fullname varchar(128) NOT NULL default '',
  email varchar(128) NOT NULL default '',
  phone varchar(32) NOT NULL default '',
  department varchar(64) NOT NULL default '',
  comment varchar(253) NOT NULL default '',
  createdate datetime NULL default NULL,
  updatedate datetime NULL default NULL,
  PRIMARY KEY (id),
  UNIQUE KEY username (username)
) ENGINE=InnoDB;"""
    if dialect == "postgresql":
        return f"""CREATE TABLE IF NOT EXISTS {u} (
  id serial PRIMARY KEY,
  username text NOT NULL,
  fullname text NOT NULL DEFAULT '',
  email text NOT NULL DEFAULT '',
  phone text NOT NULL DEFAULT '',
  department text NOT NULL DEFAULT '',
  comment text NOT NULL DEFAULT '',
  createdate timestamp with time zone,
  updatedate timestamp with time zone
);
CREATE UNIQUE INDEX IF NOT EXISTS {_idx(u, 'username_idx')} ON {u} (username);"""
    return f"""CREATE TABLE IF NOT EXISTS {u} (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username varchar(64) NOT NULL default '',
  fullname varchar(128) NOT NULL default '',
  email varchar(128) NOT NULL default '',
  phone varchar(32) NOT NULL default '',
  department varchar(64) NOT NULL default '',
  comment varchar(253) NOT NULL default '',
  createdate datetime NULL default NULL,
  updatedate datetime NULL default NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS {_idx(u, 'username')} ON {u} (username);"""


def _schema_tables(dialect):
    return _schema_core(dialect) + [_schema_userinfo(dialect)]


def schema_sql(dialect=None, create=True, drop=False, o=None):
    """Complete SQL file for a new, empty FreeRADIUS database based on the settings at the top of the file and the Database tab choices."""
    o = o or guide_opts({"db": dialect or DBT})
    dialect = {"mariadb": "mysql", "postgres": "postgresql", "pgsql": "postgresql"}.get(dialect or o["db"], dialect or o["db"])
    if dialect not in ("mysql", "postgresql", "sqlite"):
        raise UserError("Okänd databastyp. Välj mysql, postgresql eller sqlite.")
    ident = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
    if create and dialect != "sqlite":
        for what, v in (("DB_NAME", DB_NAME), ("DB_USER", DB_USER)):
            if not ident.match(v):
                raise UserError(f"{what} = {v!r} går inte att använda i en CREATE-sats. Använd bara bokstäver, siffror och understreck, eller avmarkera att databas och användare skapas.")
    keys = ["radacct", "radcheck", "radgroupcheck", "radgroupreply", "radreply", "radusergroup", "radpostauth", "nas", "userinfo"]
    want = {"radacct": o["acct"], "radpostauth": o["postauth"], "nas": o["nasdb"], "userinfo": o["userinfo"]}
    chosen = [k for k in keys if want.get(k, 1)]
    q = (lambda n: f"`{n}`") if dialect == "mysql" else (lambda n: n)
    local = DB_HOST in ("127.0.0.1", "localhost", "::1")
    out = [f"-- FreeRADIUS 3.x – tom databas för RADIUS-panel ({dialect})",
           f"-- Skapad {datetime.now():%Y-%m-%d %H:%M} utifrån inställningarna i radius_panel.py",
           "-- Tabeller: " + ", ".join(T[k] for k in chosen),
           "-- Val: " + ", ".join(t for t, on in (("accounting", o["acct"]), ("autentiseringslogg", o["postauth"]),
                                                  ("NAS-klienter i databasen", o["nasdb"]), ("NAS-Identifier", o["nasid"] and o["acct"]),
                                                  ("användarinformation", o["userinfo"]),
                                                  ("testdata", o["sample"])) if on)]
    if dialect == "mysql":
        out += ["-- Importera:  sudo mysql < radius_schema_mysql.sql", ""]
        if create:
            out += [f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"]
        out += [f"USE `{DB_NAME}`;", ""]
    elif dialect == "postgresql":
        if create:
            pw = DB_PASSWORD.replace("'", "''")
            out += ["-- Importera som superanvändare:  sudo -u postgres psql -f /tmp/radius_schema_postgresql.sql", "",
                    "DO $rp$ BEGIN",
                    f"  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{DB_USER}') THEN",
                    f"    CREATE ROLE {DB_USER} LOGIN PASSWORD '{pw}';",
                    "  END IF;", "END $rp$;",
                    f"SELECT 'CREATE DATABASE {DB_NAME} OWNER {DB_USER}' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '{DB_NAME}')\\gexec",
                    f"\\connect {DB_NAME}",
                    f"SET ROLE {DB_USER};", ""]
        else:
            out += [f"-- Importera:  psql -h {DB_HOST} -U {DB_USER} -d {DB_NAME} -f radius_schema_postgresql.sql", ""]
    else:
        out += [f"-- Importera:  sudo sqlite3 {SQLITE_PATH} < radius_schema_sqlite.sql", ""]
    if drop:
        out += ["-- VARNING: tar bort befintliga tabeller och all data i dem"]
        out += [f"DROP TABLE IF EXISTS {q(T[k])};" for k in chosen] + [""]
    stmts = dict(zip(keys, _schema_tables(dialect)))
    for k in chosen:
        st = stmts[k]
        if k == "radacct" and not o["nasid"]:
            st = "\n".join(ln for ln in st.splitlines() if not ln.strip().startswith("nasidentifier "))
        out += [st, ""]
    if o["sample"]:
        dual = " FROM DUAL" if dialect == "mysql" else ""
        out += ["-- Testdata: ta bort när installationen fungerar (läggs bara in om raden saknas)",
                f"INSERT INTO {q(T['radcheck'])} (username, attribute, op, value) SELECT 'test', 'Cleartext-Password', ':=', 'test123'{dual} "
                f"WHERE NOT EXISTS (SELECT 1 FROM {q(T['radcheck'])} WHERE username = 'test');"]
        if o["nasdb"]:
            out += [f"INSERT INTO {q(T['nas'])} (nasname, shortname, type, secret, description) "
                    f"SELECT '127.0.0.1', 'localhost', 'other', 'testing123', 'Test med radtest'{dual} "
                    f"WHERE NOT EXISTS (SELECT 1 FROM {q(T['nas'])} WHERE nasname = '127.0.0.1');"]
        out += [""]
    if create and dialect == "mysql":
        pw = DB_PASSWORD.replace("\\", "\\\\").replace("'", "\\'")
        hosts = ["localhost", "127.0.0.1"] if local else ["%"]
        out += ["-- Databasanvändare för FreeRADIUS och panelen (lösenord från DB_PASSWORD)"]
        if not local:
            out += ["-- '%' tillåter anslutning från alla adresser. Byt gärna mot FreeRADIUS- och panelserverns IP."]
        for h in hosts:
            out += [f"CREATE USER IF NOT EXISTS '{DB_USER}'@'{h}' IDENTIFIED BY '{pw}';",
                    f"GRANT SELECT, INSERT, UPDATE, DELETE ON `{DB_NAME}`.* TO '{DB_USER}'@'{h}';"]
        out += ["FLUSH PRIVILEGES;", ""]
    out += ["-- Matchande inställningar i mods-available/sql:"] + ["--   " + ln for ln in sql_module_snippet(dialect, o).splitlines()]
    return "\n".join(out) + "\n"


def sql_module_snippet(dialect=None, o=None):
    o = o or guide_opts()
    dialect = dialect or o["db"]
    lines = [f'dialect = "{dialect}"', 'driver = "rlm_sql_${dialect}"        # viktigt: standard är rlm_sql_null, som inte gör något']
    if dialect == "sqlite":
        lines += ["sqlite {", f'    filename = "{SQLITE_PATH}"', "}"]
    else:
        port = DB_PORT if dialect == DBT else {"mysql": 3306, "postgresql": 5432}[dialect]
        lines += [f'server = "{DB_HOST}"', f"port = {port}", f'login = "{DB_USER}"', 'password = "…"            # DB_PASSWORD', f'radius_db = "{DB_NAME}"']
    lines += [f'acct_table1 = "{T["radacct"]}"', f'acct_table2 = "{T["radacct"]}"', f'postauth_table = "{T["radpostauth"]}"']
    lines += [f'authcheck_table = "{T["radcheck"]}"', f'groupcheck_table = "{T["radgroupcheck"]}"',
              f'authreply_table = "{T["radreply"]}"', f'groupreply_table = "{T["radgroupreply"]}"',
              f'usergroup_table = "{T["radusergroup"]}"', "read_groups = yes"]
    if o["catchall"]:
        lines += ["read_profiles = yes", f'default_user_profile = "{DEFAULT_PROFILE}"']
    lines += [f'client_table = "{T["nas"]}"', "read_clients = yes" if o["nasdb"] else "read_clients = no            # NAS-klienter i clients.conf",
              'group_attribute = "SQL-Group"']
    return "\n".join(lines)


def db_status():
    err = None
    try:
        with Db() as db:
            db.val("SELECT 1")
    except Exception as e:
        err = str(e)
    tables = [{"key": k, "table": v, "rows": None if err else optional(lambda d, v=v: d.val(f"SELECT COUNT(*) FROM {v}"))}
              for k, v in T.items()]
    return {"type": DBT, "host": None if DBT == "sqlite" else DB_HOST, "port": None if DBT == "sqlite" else DB_PORT,
            "name": SQLITE_PATH if DBT == "sqlite" else DB_NAME, "user": None if DBT == "sqlite" else DB_USER,
            "driver": DRV.__name__, "error": err, "tables": tables,
            "profile": DEFAULT_PROFILE, "profileGroup": DEFAULT_PROFILE_GROUP,
            "nasidCol": None if err else has_col("radacct", "nasidentifier"), "defaults": GUIDE_DEFAULTS}


# ─────────────────────────────── Guide: from zero to a working instance ───────────────────────────────

def _paths(o):
    detected = GUIDE_DEFAULTS["os"]
    if o["os"] == detected:
        conf, svc, grp = FR_CONF_DIR, FR_SERVICE, FR_GROUP
    elif o["os"] == "rhel":
        conf, svc, grp = "/etc/raddb", "radiusd", "radiusd"
    else:
        conf, svc, grp = "/etc/freeradius/3.0", "freeradius", "freerad"
    fix = lambda p: conf + p[len(FR_CONF_DIR):] if p and p.startswith(FR_CONF_DIR) else p
    return {"@CONF@": conf, "@SVC@": svc, "@BIN@": svc, "@GRP@": grp, "@CA@": fix(EAP_CA_FILE), "@CERT@": fix(EAP_SERVER_CERT),
            "@KEY@": fix(EAP_SERVER_KEY), "@CRLDIR@": fix(EAP_CRL_DIR) or conf + "/certs/crl",
            "@CERTDIR@": os.path.dirname(fix(EAP_SERVER_CERT)), "@ACCT@": T["radacct"],
            "@TCERT@": fix(EAP_TTLS_CERT) or conf + "/certs/ttls.pem", "@TKEY@": fix(EAP_TTLS_KEY) or conf + "/certs/ttls.key",
            "@TLSREF@": "tls-ttls" if EAP_TTLS_CERT else "tls-common", "@SNAME@": EAP_SERVER_NAME or "radius.example.se",
            "@RADIP@": o["radip"], "@SQLITE@": SQLITE_PATH, "@SQLDIR@": os.path.dirname(SQLITE_PATH) or ".",
            "@PORT@": str(LISTEN_PORT), "@COAPORT@": str(COA_PORT)}


def eap_guide(o=None):
    o = o or guide_opts()
    P = _paths(o)

    def g(text):
        for k, v in P.items():
            text = text.replace(k, v)
        return text.strip("\n")
    deb, db = o["os"] == "debian", o["db"]
    eap_on = o["eaptls"] or o["peap"]
    S = []

    # ── Installation ──
    pk = {("debian", "mysql"): "freeradius freeradius-utils freeradius-mysql mariadb-server python3-pymysql",
          ("debian", "postgresql"): "freeradius freeradius-utils freeradius-postgresql postgresql python3-psycopg2",
          ("debian", "sqlite"): "freeradius freeradius-utils sqlite3",
          ("rhel", "mysql"): "freeradius freeradius-utils freeradius-mysql mariadb-server python3-PyMySQL",
          ("rhel", "postgresql"): "freeradius freeradius-utils freeradius-postgresql postgresql-server python3-psycopg2",
          ("rhel", "sqlite"): "freeradius freeradius-utils freeradius-sqlite sqlite"}[(o["os"], db)]
    inst = ("sudo apt update\nsudo apt install " + pk + (" eapoltest" if eap_on else "")) if deb else ("sudo dnf install " + pk)
    if not deb and db == "postgresql":
        inst += "\nsudo postgresql-setup --initdb"
    if db == "mysql":
        inst += "\nsudo systemctl enable --now mariadb"
    elif db == "postgresql":
        inst += "\nsudo systemctl enable --now postgresql"
    inst += "\nsudo systemctl enable @SVC@"
    fw = "sudo ufw allow 1812:1813/udp        # om ufw används" if deb else \
        "sudo firewall-cmd --permanent --add-service=radius\nsudo firewall-cmd --reload"
    S.append({"id": "install", "title": "Installera FreeRADIUS och databasen",
              "intro": "Installera FreeRADIUS, SQL-drivrutinen för FreeRADIUS, databasservern och Python-drivrutinen som panelen använder. "
                       "install.sh ovan gör alla steg som går att automatisera på servern. Stegen här visar vad skriptet gör och hur man gör det för hand.",
              "blocks": [{"label": "Paket" + (" (Debian/Ubuntu)" if deb else " (RHEL/Rocky/Alma)"), "code": g(inst)},
                         {"label": "Öppna RADIUS-portarna i brandväggen", "code": g(fw)}],
              "notes": [n for n in [
                  "Python-drivrutinen installeras som systempaket. pip install fungerar inte direkt på nyare Debian/Ubuntu (PEP 668)." if db != "sqlite" else "",
                  "SQLite-drivrutinen för FreeRADIUS ingår i grundpaketet på Debian/Ubuntu." if deb and db == "sqlite" else "",
                  "eapol_test finns inte som paket på RHEL. Bygg det från wpa_supplicant-källkoden eller testa från en Debian/Ubuntu-dator." if (not deb and eap_on) else ""] if n]})

    # ── Database ──
    imp = {"mysql": "sudo mysql < radius_schema_mysql.sql",
           "postgresql": "sudo cp radius_schema_postgresql.sql /tmp/\nsudo -u postgres psql -f /tmp/radius_schema_postgresql.sql",
           "sqlite": "sudo install -d -o @GRP@ -g @GRP@ -m 770 @SQLDIR@\nsudo sqlite3 @SQLITE@ < radius_schema_sqlite.sql\n"
                     "sudo chown @GRP@:@GRP@ @SQLITE@\nsudo chmod 660 @SQLITE@"}[db]
    S.append({"id": "db", "title": "Skapa databasen",
              "intro": "Ladda ner SQL-filen ovan. Den följer samma val som den här guiden: tabeller, databasanvändare och eventuell testdata.",
              "blocks": [{"label": "Importera SQL-filen", "code": g(imp)}],
              "notes": [n for n in [
                  "Panelen behöver skrivrätt till SQLite-filen och katalogen. Kör panelen som en användare i gruppen " + P["@GRP@"] + " (se steget om panelen som tjänst)." if db == "sqlite" else "",
                  "Testdatan lägger till användaren test med lösenordet test123" + (" och NAS-klienten 127.0.0.1 med hemligheten testing123" if o["nasdb"] else "") + ". Ta bort dem när allt fungerar." if o["sample"] else "",
                  ("Tabellen " + T["userinfo"] + " används bara av panelen, för namn, e-post, telefon, avdelning och kommentar på användare. FreeRADIUS läser den inte.") if o["userinfo"] else "",
                  "Kontrollera efteråt i panelens databasflik att alla tabeller hittas."] if n]})

    # ── SQL module ──
    S.append({"id": "sqlmod", "title": "Koppla FreeRADIUS till databasen (mods-available/sql)",
              "intro": g("Aktivera sql-modulen och ändra raderna nedan i @CONF@/mods-available/sql. Övriga rader kan stå kvar."),
              "blocks": [{"label": "Aktivera modulen och skydda lösenordet", "code": g(
                  "sudo ln -s ../mods-available/sql @CONF@/mods-enabled/sql\n"
                  "sudo chgrp -h @GRP@ @CONF@/mods-enabled/sql\nsudo chgrp @GRP@ @CONF@/mods-available/sql\nsudo chmod 640 @CONF@/mods-available/sql")},
                  {"label": "I blocket sql { … }", "code": "sql {\n" + "\n".join("    " + ln for ln in sql_module_snippet(db, o).splitlines()) + "\n    ...\n}"}]
              + ([{"label": "Spara inte lösenord i " + T["radpostauth"], "code": g(
                  "sudo sed -i \"s/'%{%{User-Password}:-%{Chap-Password}}'/''/\" @CONF@/mods-config/sql/main/" + db + "/queries.conf")}]
                 if (o["nopass"] and o["postauth"]) else []),
              "notes": [n for n in [
                  "driver måste ändras. Med standardvärdet rlm_sql_null startar FreeRADIUS utan fel men läser och skriver ingenting i databasen.",
                  "Debian lägger ett tls { … }-block inuti mysql { … } som pekar på certifikatfiler som inte finns. Kommentera bort hela tls-blocket om FreeRADIUS inte kan ansluta till MariaDB." if db == "mysql" else "",
                  "default_user_profile krävs för standardregeln. Slå på regeln under Grupper → Standardregel i panelen." if o["catchall"] else "",
                  "NAS-klienterna i databasen läses bara när FreeRADIUS startar. Starta om efter ändringar under NAS-klienter." if o["nasdb"] else ""] if n]})

    # ── sites-enabled ──
    site = ["# @CONF@/sites-enabled/default", "authorize {"] + (["    rewrite_calling_station_id      # MAC som AA-BB-CC-DD-EE-FF"] if o["macnorm"] else []) + ["    ...", "    -sql", "}"]
    if o["macnorm"]:
        site += ["preacct {", "    rewrite_calling_station_id", "    ...", "}"]
    if o["acct"]:
        site += ["accounting {", "    ...", "    -sql", "}"]
    if o["simul"]:
        site += ["session {", "    sql             # avkommentera: krävs för Simultaneous-Use", "}"]
    if o["postauth"]:
        site += ["post-auth {", "    ...", "    -sql", "    Post-Auth-Type REJECT {", "        -sql        # loggar även nekade försök", "        ...", "    }", "}"]
    blocks = [{"label": "Kontrollera att sql används i rätt sektioner", "code": g("\n".join(site))}]
    if not o["nasdb"]:
        blocks.append({"label": g("NAS-klienter i @CONF@/clients.conf"), "code": g(
            "client sw-core-1 {\n    ipaddr = 10.0.0.2          # eller ett nät, t.ex. 10.0.0.0/24\n    secret = …\n    shortname = sw-core-1\n}")})
    S.append({"id": "sites", "title": "Använd databasen vid inloggning" + (", accounting" if o["acct"] else "") + (" och loggning" if o["postauth"] else ""),
              "intro": "Standardfilerna innehåller redan -sql i de flesta sektioner. Minustecknet betyder att modulen hoppas över om den inte är laddad. Kontrollera att raderna inte är bortkommenterade.",
              "blocks": blocks,
              "notes": [n for n in [
                  "Inställningarna för inner-tunnel finns i steget om PEAP och TTLS." if o["peap"] else "",
                  "Simultaneous-Use räknar öppna sessioner i radacct. Sessioner som hängt sig kan stängas under Sessioner i panelen." if o["simul"] else ""] if n]})

    # ── Certificates ──
    if eap_on:
        S.append({"id": "certs", "title": "Certifikatfiler och rättigheter",
                  "intro": "Från CA-hanteraren behövs servercertifikatet (typ server, EKU serverAuth) med nyckel och kedja"
                           + (", samt certifikatet för den CA som utfärdar klientcertifikaten. Klientcertifikaten ska vara av typ klient (EKU clientAuth)." if o["eaptls"] else
                              ", samt CA-certifikatet som klienterna ska lita på."),
                  "blocks": [
                      {"label": "Kopiera filerna till FreeRADIUS", "code": g("""
sudo install -d -m 750 -o root -g @GRP@ @CERTDIR@

# Servercertifikatet följt av mellanliggande CA (cert.pem + chain.pem från CA-hanteraren)
cat cert.pem chain.pem | sudo tee @CERT@ > /dev/null
sudo cp key.pem @KEY@

# CA-certifikat: rot-CA, och eventuell mellanliggande CA efter den
cat rot-ca.pem mellan-ca.pem | sudo tee @CA@ > /dev/null

sudo chown root:@GRP@ @CERT@ @KEY@ @CA@
sudo chmod 640 @KEY@
sudo chmod 644 @CERT@ @CA@""")},
                      {"label": "Kontrollera att kedjan och nyckeln hör ihop", "code": g("""
openssl verify -CAfile @CA@ @CERT@
openssl x509 -noout -pubkey -in @CERT@ | openssl sha256
openssl pkey -pubout -in @KEY@ | openssl sha256      # samma hash som raden ovan""")}],
                  "notes": ["Servercertifikatet behöver EKU serverAuth, annars vägrar Windows att ansluta. Ett DNS-namn i SAN gör det enkelt att låsa klientprofilen till rätt server.",
                            "Om servercertifikatet och klientcertifikaten kommer från olika CA ska " + P["@CA@"] + " innehålla klient-CA:n." if o["eaptls"] else
                            "certificate_file ska innehålla hela kedjan utom roten."]})

        default_type = "peap" if o["peap"] else "tls"
        eapconf = ["eap {", f"    default_eap_type = {default_type}", "    ...", "    tls-config tls-common {",
                   '        private_key_password = ""   # tomt om nyckeln är okrypterad, som från CA-hanteraren',
                   "        private_key_file = @KEY@", "        certificate_file = @CERT@   # servercertifikat + mellanliggande CA",
                   "        ca_file = @CA@" + ("              # CA som klientcertifikaten måste vara utfärdade av" if o["eaptls"] else ""),
                   '        tls_min_version = "1.2"', ('        tls_max_version = "1.3"     # kräver FreeRADIUS 3.2' if o["tls13"] else '        tls_max_version = "1.2"     # 1.3 stöds först i 3.2 och inte av alla klienter'),
                   '        ecdh_curve = "prime256v1"']
        if o["crl"]:
            eapconf += ["        check_crl = yes             # se steget om CRL", "        ca_path = @CRLDIR@", "        check_all_crl = yes"]
        if o["eaptls"]:
            eapconf += ["        check_cert_cn = %{User-Name}    # certifikatets CN måste vara samma som identiteten"]
        eapconf += ["    }"]
        if o["eaptls"]:
            eapconf += ["    tls {", "        tls = tls-common", "        copy_request_to_tunnel = yes   # EAP-TLS har ingen tunnel, raden finns för enhetlighet med peap/ttls", "    }"]
        if o["peap"]:
            for m in ("peap", "ttls"):
                eapconf += [f"    {m} {{", "        tls = @TLSREF@", "        default_eap_type = mschapv2",
                            "        copy_request_to_tunnel = yes", '        virtual_server = "inner-tunnel"', "    }"]
        eapconf += ["}"]
        S.append({"id": "eap", "title": "Peka EAP på certifikaten (mods-available/eap)",
                  "intro": g("Ändra raderna nedan i @CONF@/mods-available/eap. Modulen är aktiverad som standard."),
                  "blocks": [{"label": "I blocket eap { … }", "code": g("\n".join(eapconf))}],
                  "notes": [n for n in [
                      "Klienter som bara klarar EAP-TLS svarar med NAK på PEAP och byter metod själva, så default_eap_type = peap fungerar även för dem." if (o["peap"] and o["eaptls"]) else "",
                      "Ta bort eller kommentera ut blocken för metoder du inte använder, till exempel md5, leap och gtc."] if n]})

    if o["peap"]:
        S.append({"id": "ttls", "title": "TTLS och PEAP: servercertifikat och klientprofil",
                  "intro": "TTLS och PEAP använder bara ett servercertifikat. Klienten bygger en krypterad tunnel och loggar sedan in med användarnamn och lösenord från panelen.",
                  "blocks": [
                      {"label": "Inställningar i klientens wifi- eller nätverksprofil", "code": g("""
EAP-metod             TTLS (inre: MSCHAPv2 eller PAP)  eller  PEAP (inre: MSCHAPv2)
CA-certifikat         den CA som utfärdat servercertifikatet (rot-CA:n, inte servercertifikatet)
Servernamn / domän    @SNAME@     (DNS-namnet i servercertifikatets SAN)
Anonym identitet      anonymous     (valfritt, döljer användarnamnet utanför tunneln)
Identitet / lösenord  användarnamn och lösenord från panelen""")},
                      {"label": "Valfritt: eget servercertifikat för TTLS/PEAP", "code": g("""
tls-config tls-ttls {
    private_key_password = ""
    private_key_file = @TKEY@
    certificate_file = @TCERT@
    ca_file = @CA@
    tls_min_version = "1.2"
    tls_max_version = "1.2"
}
peap { tls = tls-ttls  ... }
ttls { tls = tls-ttls  ... }""")},
                      {"label": "Testa TTLS med eapol_test, filen ttls.conf", "code": g("""
network={
    key_mgmt=WPA-EAP
    eap=TTLS
    identity="anna.s"
    anonymous_identity="anonymous"
    password="Hemligt1"
    phase2="auth=MSCHAPV2"            # eller auth=PAP
    ca_cert="ca.pem"
    domain_suffix_match="@SNAME@"
}

# eapol_test -c ttls.conf -a 127.0.0.1 -s testing123""")}],
                  "notes": ["MSCHAPv2 kräver lösenordstypen Cleartext-Password eller NT-Password i panelen. TTLS med PAP fungerar även med SSHA-hashade lösenord.",
                            "Utan CA-certifikat och servernamn i klientprofilen kan klienten luras att skicka lösenordet till en falsk server.",
                            "Sätt EAP_SERVER_NAME överst i radius_panel.py så visas ditt servernamn här, och EAP_TTLS_CERT/EAP_TTLS_KEY om TTLS/PEAP ska ha eget certifikat."]})

    if o["crl"]:
        S.append({"id": "crl", "title": "Återkallade certifikat (CRL)",
                  "intro": "Med check_crl vägrar FreeRADIUS klientcertifikat som är återkallade i CA-hanteraren. OpenSSL hittar CA och CRL i katalogen via hash-länkar.",
                  "blocks": [{"label": "Lägg CA och CRL i katalogen och skapa hash-länkar", "code": g("""
sudo install -d -m 750 -o root -g @GRP@ @CRLDIR@
sudo cp rot-ca.pem mellan-ca.pem @CRLDIR@/
sudo cp rot-ca.crl.pem mellan-ca.crl.pem @CRLDIR@/     # CRL exporterad från CA-hanteraren
sudo openssl rehash @CRLDIR@                            # äldre OpenSSL: sudo c_rehash @CRLDIR@
sudo chown -R root:@GRP@ @CRLDIR@
sudo systemctl restart @SVC@""")}],
                  "notes": ["Viktigt: när en CRL passerar sitt nextUpdate-datum nekas alla klienter. Förnya CRL:en i god tid, kopiera hit, kör rehash och starta om, gärna med ett schemalagt jobb."]})

    if o["eaptls"]:
        S.append({"id": "tls", "title": "Koppla klientcertifikat till användare i panelen",
                  "intro": "Vid EAP-TLS är användarnamnet den identitet klienten skickar, vanligen certifikatets CN. Skapa användaren i panelen med samma namn och utan lösenord.",
                  "blocks": [{"label": g("@CONF@/sites-enabled/default, först i sektionen post-auth { … }"), "code": """
post-auth {
    # EAP-TLS: authorize avbryts av eap-modulen, så användarens attribut och spärr hämtas här
    if (&EAP-Type == TLS) {
        sql.authorize
        if (notfound) {
            reject                  # certifikatet tillhör ingen användare i panelen
        }
        elsif (&control:Auth-Type == Reject) {
            reject                  # användaren är spärrad i panelen
        }
    }
    ...""".strip("\n")},
                      {"label": "Testa EAP-TLS med eapol_test, filen eap-tls.conf", "code": """
network={
    key_mgmt=WPA-EAP
    eap=TLS
    identity="anna.s"
    ca_cert="ca.pem"
    client_cert="anna.s.crt"
    private_key="anna.s.key"
}

# eapol_test -c eap-tls.conf -a 127.0.0.1 -s testing123""".strip("\n")}],
                  "notes": ["check_cert_cn hindrar en klient från att skicka någon annans namn för att få dennes VLAN. Windows datorcertifikat skickar host/dator.domän, så justera i så fall regeln.",
                            "Ta bort reject vid notfound om alla giltiga certifikat ska godkännas." + (" Standardregeln i läget Endast standardattribut gör att alla räknas som hittade." if o["catchall"] else ""),
                            "Kontrollera med " + P["@BIN@"] + " -X att sql.authorize körs i post-auth och att VLAN-attributen finns i Access-Accept."]})

    if o["peap"]:
        S.append({"id": "tunnel", "title": "PEAP och TTLS: skicka svar från tunneln och använd attribut i tunneln",
                  "intro": "Vid PEAP och TTLS slås användaren upp i inner-tunnel. För att VLAN och andra svarsattribut från panelen ska nå NAS:en måste de kopieras ut ur tunneln.",
                  "blocks": [
                      {"label": g("@CONF@/sites-enabled/inner-tunnel, sektionen post-auth { … }: ändra if (0) till if (1)"), "code": """
post-auth {
    ...
    if (1) {
        update reply {
            User-Name !* ANY
            Message-Authenticator !* ANY
            EAP-Message !* ANY
            Proxy-State !* ANY
            MS-MPPE-Encryption-Types !* ANY
            MS-MPPE-Encryption-Policy !* ANY
            MS-MPPE-Send-Key !* ANY
            MS-MPPE-Recv-Key !* ANY
        }
        update {
            &outer.session-state: += &reply:
        }
    }

    # Valfritt: skicka den riktiga användaren i Access-Accept, så att sessionerna visar rätt namn
    update outer.session-state {
        User-Name := &User-Name
    }
}""".strip("\n")},
                      {"label": g("@CONF@/sites-enabled/default, sektionen post-auth { … }: ska redan finnas"), "code": "post-auth {\n    ...\n    update {\n        &reply: += &session-state:\n    }\n}"},
                      {"label": "sql i inner-tunnel", "code": g("\n".join(
                          ["# @CONF@/sites-enabled/inner-tunnel", "authorize {", "    ...", "    -sql", "}"]
                          + (["session {", "    sql", "}"] if o["simul"] else [])
                          + (["post-auth {", "    -sql", "}"] if o["postauth"] else [])))}],
                  "notes": ["copy_request_to_tunnel = yes (steget om EAP) gör att kontrollattribut som Calling-Station-Id och NAS-IP-Address fungerar i tunneln.",
                            "use_tunneled_reply = yes gör samma sak i 3.0 men är föråldrat och borttaget i 3.2. Använd inte båda, då dubbleras attributen."]})

    # ── NAS ──
    nb = []
    if o["vendor"] in ("cisco", "both"):
        c = ["aaa new-model", "radius server FREERADIUS", " address ipv4 @RADIP@ auth-port 1812 acct-port 1813", " key <delad hemlighet>",
             "aaa group server radius RADIUS-GRP", " server name FREERADIUS", "",
             "aaa authentication dot1x default group RADIUS-GRP", "aaa authorization network default group RADIUS-GRP"]
        if o["acct"]:
            c += ["aaa accounting dot1x default start-stop group RADIUS-GRP", "aaa accounting update newinfo periodic 15"]
        if o["coa"]:
            c += ["", "aaa server radius dynamic-author", " client @RADIP@ server-key <delad hemlighet>", " auth-type any"]
        c += ["", "radius-server attribute 6 on-for-login-auth", "radius-server attribute 8 include-in-access-req",
              "radius-server attribute 25 access-request include", "radius-server attribute 31 mac format ietf upper-case",
              "radius-server vsa send authentication", "radius-server vsa send accounting", "dot1x system-auth-control", "",
              "interface GigabitEthernet1/0/5", " switchport mode access", " switchport access vlan 10",
              " authentication host-mode multi-auth", " authentication order dot1x mab", " authentication priority dot1x mab",
              " authentication port-control auto", " mab", " dot1x pae authenticator"]
        nb.append({"label": "Cisco IOS/IOS-XE (switch med 802.1X och MAB)", "code": g("\n".join(c))})
        nb.append({"label": "Cisco: valfritt, inloggning på switchen med RADIUS (snabbvalet Cisco admin)", "code":
                   "aaa authentication login default group RADIUS-GRP local\naaa authorization exec default group RADIUS-GRP local"})
    if o["vendor"] in ("unifi", "both"):
        u = ["UniFi Network → Inställningar → Profiler → RADIUS → Skapa ny",
             "  Autentiseringsserver     @RADIP@  port 1812, delad hemlighet"]
        if o["acct"]:
            u += ["  Accounting               På, @RADIP@  port 1813   (krävs för sessioner och avautentisering)",
                  "  Interim Update           På, t.ex. 600 sekunder"]
        u += ["  VLAN-stöd                På (trådlöst och/eller trådbundet) om VLAN från panelen ska användas", "",
              "UniFi Network → WiFi → nätverket",
              "  Säkerhet                 WPA2/WPA3 Enterprise med RADIUS-profilen ovan",
              "  eller för MAB/iPSK       WPA2 Personal + RADIUS MAC-autentisering, MAC-format aabbccddeeff"]
        nb.append({"label": "UniFi (menynamnen skiljer något mellan versioner av UniFi Network)", "code": g("\n".join(u))})
    S.append({"id": "nas", "title": "Konfigurera switchar och accesspunkter",
              "intro": "NAS:en pekas mot FreeRADIUS på " + o["radip"] + ". Lägg till varje NAS, eller hela nätet den finns i, "
                       + ("under NAS-klienter i panelen med samma delade hemlighet och starta om FreeRADIUS." if o["nasdb"] else "i clients.conf med samma delade hemlighet."),
              "blocks": nb,
              "notes": [n for n in [
                  "Panelen skickar avautentisering själv, från datorn den körs på, till UDP " + P["@COAPORT@"] + " på NAS:en. NAS:en måste godkänna den adressen som CoA-klient (" + o["radip"] + " ovan om panelen körs på RADIUS-servern)." if o["coa"] else "",
                  "Varje UniFi-AP är en egen NAS med egen IP. Lägg in AP-nätet som ett nät, t.ex. 10.0.20.0/24, så räcker en rad." if o["vendor"] in ("unifi", "both") else "",
                  "Cisco skickar MAC-adressen som användarnamn vid MAB i formatet aabbccddeeff, samma som panelens MAB-hjälp." if o["vendor"] in ("cisco", "both") else "",
                  "Med MAC-normalisering får Calling-Station-Id formatet AA-BB-CC-DD-EE-FF oavsett NAS, vilket är det format snabbvalet Lås till MAC använder." if o["macnorm"] else "",
                  "Accounting är avstängt i valen, så sessioner och avautentisering fungerar inte." if not o["acct"] else ""] if n]})

    if o["nasid"] and o["coa"]:
        S.append({"id": "nasid", "title": "NAS-Identifier för avautentisering (UniFi)",
                  "intro": "UniFi kräver NAS-Identifier i Disconnect-Request. SQL-filen ovan skapar kolumnen nasidentifier i radacct. FreeRADIUS behöver fylla i den.",
                  "blocks": [{"label": "Befintlig databas utan kolumnen", "code": nasid_alter(db)},
                             {"label": "Låt FreeRADIUS fylla i kolumnen", "code": nasid_unlang()}],
                  "notes": ["Nya sessioner får värdet vid Start eller nästa Interim-Update. Sessionslistan visar NAS-Identifier under NAS-adressen."]})

    if o["cleanup"] and (o["acct"] or o["postauth"]):
        S.append({"id": "cleanup", "title": "Rensa gammal historik",
                  "intro": f"Ett dagligt jobb tar bort inloggningsloggar och avslutade sessioner äldre än {o['keepdays']} dagar, och stänger sessioner som inte uppdaterats på ett dygn.",
                  "blocks": [{"label": "/etc/cron.daily/radius-panel-cleanup", "code": "#!/bin/sh\n" + _cleanup_cmd(o) + "\n" + "\n".join(_cleanup_sql(o)) + "\nSQL"},
                             {"label": "Gör filen körbar", "code": "sudo chmod 755 /etc/cron.daily/radius-panel-cleanup"}],
                  "notes": ["Stängningen av hängande sessioner förutsätter att NAS:en skickar Interim-Update oftare än en gång per dygn. Annars stängs långa sessioner felaktigt.",
                            "Antalet dagar ändras under Rensa gammal historik i valen ovan."]})

    # ── Panel ──
    if o["service"]:
        unit = """
sudo useradd --system --no-create-home --shell /usr/sbin/nologin radpanel
""" + ("sudo usermod -aG @GRP@ radpanel          # skrivrätt till SQLite-filen\n" if db == "sqlite" else "") + """sudo install -d -o radpanel -g radpanel -m 750 /opt/radius-panel
sudo install -o radpanel -g radpanel -m 640 radius_panel.py /opt/radius-panel/

sudo tee /etc/systemd/system/radius-panel.service > /dev/null <<'EOF'
[Unit]
Description=RADIUS-panel
After=network-online.target""" + {"mysql": " mariadb.service", "postgresql": " postgresql.service", "sqlite": ""}[db] + """

[Service]
User=radpanel
WorkingDirectory=/opt/radius-panel
ExecStart=/usr/bin/python3 /opt/radius-panel/radius_panel.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now radius-panel
journalctl -u radius-panel -f      # loggen"""
        sudo_rule = """
echo "radpanel ALL=(root) NOPASSWD: /usr/bin/systemctl restart @SVC@, /usr/sbin/@SVC@ -XC" \\
  | sudo tee /etc/sudoers.d/radius-panel.tmp > /dev/null
sudo visudo -cf /etc/sudoers.d/radius-panel.tmp && sudo install -m 440 /etc/sudoers.d/radius-panel.tmp /etc/sudoers.d/radius-panel
sudo rm -f /etc/sudoers.d/radius-panel.tmp"""
        S.append({"id": "service", "title": "Kör panelen som tjänst",
                  "intro": "Panelen körs som en egen systemanvändare och startar automatiskt. Granskningsloggen hamnar i /opt/radius-panel.",
                  "blocks": [{"label": "Användare, filer och systemd-tjänst", "code": g(unit)},
                             {"label": "Låt panelen starta om FreeRADIUS (knappen i sidhuvudet)", "code": g(sudo_rule)}],
                  "notes": ["radius_panel.py innehåller databasens lösenord och panelens administratörslösenord. Därför chmod 640.",
                            "Sudo-regeln tillåter bara exakt de två kommandona. Panelen kör konfigurationskontrollen först och startar inte om FreeRADIUS om den misslyckas. Kommandona styrs av FR_RESTART_COMMAND och FR_CHECK_COMMAND överst i radius_panel.py.",
                            "Uppdatera panelen genom att ersätta filen och köra sudo systemctl restart radius-panel."]})
    if o["https"]:
        S.append({"id": "https", "title": "HTTPS framför panelen (nginx)",
                  "intro": "Panelen lyssnar fortsatt på 127.0.0.1, och nginx tar emot HTTPS. Ett servercertifikat från CA-hanteraren fungerar.",
                  "blocks": [{"label": "Installera nginx", "code": "sudo apt install nginx" if deb else "sudo dnf install nginx\nsudo setsebool -P httpd_can_network_connect 1   # SELinux: tillåt proxy till panelen"},
                             {"label": "/etc/nginx/conf.d/radius-panel.conf", "code": g("""
server {
    listen 443 ssl;
    server_name panel.example.se;
    ssl_certificate     /etc/ssl/radius-panel/cert.pem;   # servercertifikat + kedja
    ssl_certificate_key /etc/ssl/radius-panel/key.pem;

    location / {
        proxy_pass http://127.0.0.1:@PORT@;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}""")}],
                  "notes": ["Sätt ADMIN_PASSWORD överst i radius_panel.py. Panelen kräver det bara när den själv lyssnar på nätet, men bakom nginx är den annars öppen för alla som når nginx.",
                            "Begränsa gärna åtkomsten till admin-nätet med allow/deny i nginx."]})

    # ── Test ──
    tb = [{"label": "Felsökningsläge: visar varje steg i varje förfrågan", "code": g("sudo systemctl stop @SVC@\nsudo @BIN@ -X          # Ctrl+C när du är klar\nsudo systemctl start @SVC@")},
          {"label": "Grundtest med radtest från RADIUS-servern", "code": "radtest test test123 127.0.0.1 0 testing123" if o["sample"] else
           "radtest <användare> <lösenord> 127.0.0.1 0 testing123     # användare med Cleartext-Password i panelen"}]
    checks = ["Databasfliken: alla valda tabeller hittas och anslutningen är grön.",
              "radtest ger Access-Accept, och svarsattributen från panelen syns i svaret."]
    if o["postauth"]:
        checks.append("Autentiseringar: försöket syns med rätt resultat.")
    if o["acct"]:
        checks.append("Sessioner: en riktig inloggning via switch eller AP syns som aktiv session efter en stund.")
    if o["coa"]:
        checks.append("Avautentisera en testklient. Svaret ska vara Disconnect-ACK eller CoA-ACK.")
    if o["catchall"]:
        checks.append("Standardregeln: en okänd MAC via MAB får svarsattributen från regeln.")
    S.append({"id": "test", "title": "Testa och checklista",
              "intro": "radtest testar lösenord (PAP) utan switch. Den lokala klienten 127.0.0.1 med hemligheten testing123 finns i clients.conf som standard.",
              "blocks": tb, "notes": checks})

    for i, s in enumerate(S, 1):
        s["title"] = f"{i}. {s['title']}"
    return {"sections": S, "opts": o, "snippet": sql_module_snippet(db, o),
            "paths": {"conf": P["@CONF@"], "ca": P["@CA@"], "cert": P["@CERT@"], "key": P["@KEY@"], "crl": P["@CRLDIR@"] if o["crl"] else ""}}


# ─────────────────────────────── install.sh ───────────────────────────────

def _sq(v):
    """Quotes a value for bash."""
    return "'" + str(v).replace("'", "'\"'\"'") + "'"


def _frq(v):
    """Quotes a value as a FreeRADIUS string."""
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _packages(o):
    deb, db, eap_on = o["os"] == "debian", o["db"], o["eaptls"] or o["peap"]
    pk = {("debian", "mysql"): "freeradius freeradius-utils freeradius-mysql mariadb-server python3-pymysql",
          ("debian", "postgresql"): "freeradius freeradius-utils freeradius-postgresql postgresql python3-psycopg2",
          ("debian", "sqlite"): "freeradius freeradius-utils sqlite3",
          ("rhel", "mysql"): "freeradius freeradius-utils freeradius-mysql mariadb-server python3-PyMySQL",
          ("rhel", "postgresql"): "freeradius freeradius-utils freeradius-postgresql postgresql-server python3-psycopg2",
          ("rhel", "sqlite"): "freeradius freeradius-utils freeradius-sqlite sqlite"}[(o["os"], db)]
    extra = ["openssl"]
    if deb and eap_on:
        extra.append("eapoltest")
    if o["https"]:
        extra.append("nginx")
    if o["service"]:
        extra.append("sudo")
    return pk + " " + " ".join(extra)


def _sql_module_file(o):
    db = o["db"]
    L = ["# Skapad av RADIUS-panel. Originalet finns i säkerhetskopian av konfigurationskatalogen.", "sql {",
         f'\tdialect = "{db}"', '\tdriver = "rlm_sql_${dialect}"']
    if db == "sqlite":
        L += ["\tsqlite {", f"\t\tfilename = {_frq(SQLITE_PATH)}", "\t\tbusy_timeout = 200", "\t}"]
    else:
        port = DB_PORT if db == DBT else {"mysql": 3306, "postgresql": 5432}[db]
        L += [f"\tserver = {_frq(DB_HOST)}", f"\tport = {port}", f"\tlogin = {_frq(DB_USER)}",
              f"\tpassword = {_frq(DB_PASSWORD)}", f"\tradius_db = {_frq(DB_NAME)}"]
    L += [f'\tacct_table1 = "{T["radacct"]}"', f'\tacct_table2 = "{T["radacct"]}"', f'\tpostauth_table = "{T["radpostauth"]}"',
          f'\tauthcheck_table = "{T["radcheck"]}"', f'\tgroupcheck_table = "{T["radgroupcheck"]}"',
          f'\tauthreply_table = "{T["radreply"]}"', f'\tgroupreply_table = "{T["radgroupreply"]}"',
          f'\tusergroup_table = "{T["radusergroup"]}"', "\tdelete_stale_sessions = yes",
          "\tpool {", "\t\tstart = ${thread[pool].start_servers}", "\t\tmin = ${thread[pool].min_spare_servers}",
          "\t\tmax = ${thread[pool].max_servers}", "\t\tspare = ${thread[pool].max_spare_servers}",
          "\t\tuses = 0", "\t\tretry_delay = 30", "\t\tlifetime = 0", "\t\tidle_timeout = 60", "\t}",
          "\tread_groups = yes"]
    if o["catchall"]:
        L += ["\tread_profiles = yes", f"\tdefault_user_profile = {_frq(DEFAULT_PROFILE)}"]
    L += [f"\tread_clients = {'yes' if o['nasdb'] else 'no'}", f'\tclient_table = "{T["nas"]}"',
          '\tgroup_attribute = "SQL-Group"', "\t$INCLUDE ${modconfdir}/${.:name}/main/${dialect}/queries.conf", "}"]
    return "\n".join(L)


def _eap_module_file(o, P):
    tlsmax = "1.3" if o["tls13"] else "1.2"
    L = ["# Skapad av RADIUS-panel. Originalet finns i säkerhetskopian av konfigurationskatalogen.", "eap {",
         f"\tdefault_eap_type = {'peap' if o['peap'] else 'tls'}", "\ttimer_expire = 60", "\tignore_unknown_eap_types = no",
         "\tcisco_accounting_username_bug = no", "\tmax_sessions = ${max_requests}", "", "\ttls-config tls-common {",
         '\t\tprivate_key_password = ""', f"\t\tprivate_key_file = {P['@KEY@']}", f"\t\tcertificate_file = {P['@CERT@']}",
         f"\t\tca_file = {P['@CA@']}", "\t\tfragment_size = 1024", "\t\tinclude_length = yes", '\t\tcipher_list = "DEFAULT"',
         "\t\tcipher_server_preference = yes", '\t\ttls_min_version = "1.2"', f'\t\ttls_max_version = "{tlsmax}"',
         '\t\tecdh_curve = "prime256v1"']
    if o["crl"]:
        L += ["\t\tcheck_crl = yes", f"\t\tca_path = {P['@CRLDIR@']}", "\t\tcheck_all_crl = yes"]
    if o["eaptls"]:
        L += ["\t\tcheck_cert_cn = %{User-Name}"]
    L += ["\t\tcache {", "\t\t\tenable = no", "\t\t}", "\t\tverify {", "\t\t}", "\t\tocsp {", "\t\t\tenable = no", "\t\t}", "\t}"]
    if o["eaptls"]:
        L += ["", "\ttls {", "\t\ttls = tls-common", "\t\tcopy_request_to_tunnel = yes\t# EAP-TLS har ingen tunnel, raden finns för enhetlighet med peap/ttls", "\t}"]
    if o["peap"]:
        for m in ("ttls", "peap"):
            L += ["", f"\t{m} {{", "\t\ttls = tls-common", "\t\tdefault_eap_type = mschapv2", "\t\tcopy_request_to_tunnel = yes",
                  "\t\tuse_tunneled_reply = no", '\t\tvirtual_server = "inner-tunnel"', "\t}"]
        L += ["", "\tmschapv2 {", "\t}"]
    L += ["}"]
    return "\n".join(L)


def _cleanup_sql(o):
    d, a, p, k = o["db"], T["radacct"], T["radpostauth"], int(o["keepdays"])
    if d == "mysql":
        old, stale, now = f"NOW() - INTERVAL {k} DAY", "NOW() - INTERVAL 1 DAY", "NOW()"
    elif d == "postgresql":
        old, stale, now = f"NOW() - INTERVAL '{k} days'", "NOW() - INTERVAL '1 day'", "NOW()"
    else:
        old, stale, now = f"datetime('now','localtime','-{k} days')", "datetime('now','localtime','-1 day')", "datetime('now','localtime')"
    q = []
    if o["postauth"]:
        q.append(f"DELETE FROM {p} WHERE authdate < {old};")
    if o["acct"]:
        q.append(f"DELETE FROM {a} WHERE acctstoptime IS NOT NULL AND acctstoptime < {old};")
        q.append(f"UPDATE {a} SET acctstoptime = {now}, acctterminatecause = 'Stale-Session' "
                 f"WHERE acctstoptime IS NULL AND COALESCE(acctupdatetime, acctstarttime) < {stale};")
    return q


def _cleanup_cmd(o):
    d = o["db"]
    if d == "mysql":
        return f"mysql {_sq(DB_NAME)} <<'SQL'"
    if d == "postgresql":
        return f"runuser -u postgres -- psql -q -d {_sq(DB_NAME)} <<'SQL'"
    return f"sqlite3 {_sq(SQLITE_PATH)} <<'SQL'"


NASID_SNIPPET = """\t# RADIUS-panel: spara NAS-Identifier för avautentisering
\tif (&NAS-Identifier && (&Acct-Status-Type == Start || &Acct-Status-Type == Interim-Update)) {
\t\tupdate control {
\t\t\t&Tmp-String-9 := "%{sql:UPDATE @ACCT@ SET nasidentifier = '%{NAS-Identifier}' WHERE acctuniqueid = '%{Acct-Unique-Session-Id}'}"
\t\t}
\t}"""

TLS_SNIPPET = """\t# RADIUS-panel: EAP-TLS hämtar användarens attribut och spärr från SQL (authorize avbryts av eap)
\tif (&EAP-Type == TLS) {
\t\tsql.authorize
\t\tif (notfound) {
\t\t\treject
\t\t}
\t\telsif (&control:Auth-Type == Reject) {
\t\t\treject
\t\t}
\t}"""


def install_sh(o):
    P = _paths(o)
    deb, db = o["os"] == "debian", o["db"]
    eap_on = o["eaptls"] or o["peap"]
    sql = schema_sql(db, bool(o["create"]), bool(o["drop"]), o)
    chosen = ", ".join(t for t, on in (("accounting", o["acct"]), ("inloggningslogg", o["postauth"]), ("NAS i databasen", o["nasdb"]),
                                       ("användarinformation", o["userinfo"]), ("testdata", o["sample"]), ("EAP-TLS", o["eaptls"]),
                                       ("PEAP/TTLS", o["peap"]), ("CRL", o["crl"]), ("TLS 1.3", o["tls13"]), ("standardregel", o["catchall"]),
                                       ("Simultaneous-Use", o["simul"]), ("MAC-normalisering", o["macnorm"]),
                                       ("inga lösenord i loggen", o["nopass"] and o["postauth"]), ("NAS-Identifier", o["nasid"]),
                                       ("rensning", o["cleanup"]), ("systemd-tjänst", o["service"]), ("HTTPS", o["https"])) if on)
    S = []
    w = S.append
    w(f"""#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════════════
#  RADIUS-panel – installation av FreeRADIUS 3.x med {db} på {'Debian/Ubuntu' if deb else 'RHEL/Rocky/Alma'}
#  Skapad {datetime.now():%Y-%m-%d %H:%M} av radius_panel.py
#  Val: {chosen}
#
#  Lägg filerna så här och kör:  sudo bash install.sh
#    install.sh
#    radius_panel.py            (valfritt, installeras som tjänst)
#    certs/server.pem           servercertifikat + mellanliggande CA  (för EAP)
#    certs/server.key           serverns privata nyckel
#    certs/ca.pem               CA-certifikat (rot + mellanliggande)
#    certs/crl/*.pem            CA-certifikat och CRL                 (om CRL är valt)
#    certs/panel.pem, panel.key certifikat för panelens HTTPS         (om HTTPS är valt)
#
#  Skriptet tar en säkerhetskopia av {P['@CONF@']} innan något ändras och kan
#  köras flera gånger. Ändringar i FreeRADIUS-filer märks med "RADIUS-panel".
# ════════════════════════════════════════════════════════════════════════════
set -euo pipefail

CONF={_sq(P['@CONF@'])}
SVC={_sq(P['@SVC@'])}
GRP={_sq(P['@GRP@'])}
DIALECT={_sq(db)}
DB_NAME={_sq(DB_NAME)}
SQLITE_PATH={_sq(SQLITE_PATH)}
PANEL_DIR=/opt/radius-panel
PANEL_PORT={LISTEN_PORT}
SRC="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
CERTS="$SRC/certs"
LOG=/tmp/radius-panel-install.log
TODO=()

say()  {{ printf '\\n\\033[1;36m==> %s\\033[0m\\n' "$*"; }}
ok()   {{ printf '    \\033[32mOK\\033[0m  %s\\n' "$*"; }}
warn() {{ printf '    \\033[33m!!\\033[0m  %s\\n' "$*"; TODO+=("$*"); }}
die()  {{ printf '\\n\\033[1;31mFEL: %s\\033[0m\\n' "$*" >&2; exit 1; }}

# Infoga innehållet i fil $3 efter första raden i $1 som matchar $2
ins_after() {{ awk -v pat="$2" -v f="$3" '{{print}} !d && $0 ~ pat {{while((getline l < f)>0) print l; d=1}}' "$1" > "$1.rp" && cat "$1.rp" > "$1" && rm -f "$1.rp"; }}
# Infoga innehållet i fil $3 sist i sektionen $2 i fil $1
ins_end() {{ awk -v sec="$2" -v f="$3" '$0 ~ "^"sec" [{{]" {{s=1}} s && /^}}/ {{while((getline l < f)>0) print l; s=0}} {{print}}' "$1" > "$1.rp" && cat "$1.rp" > "$1" && rm -f "$1.rp"; }}
# Finns en aktiv rad som matchar $3 i sektionen $2 i fil $1?
in_section() {{ awk -v sec="$2" '$0 ~ "^"sec" [{{]" {{s=1}} s {{print}} s && /^}}/ {{s=0}}' "$1" | grep -Eq "$3"; }}

[[ $EUID -eq 0 ]] || die "Kör skriptet som root: sudo bash install.sh"
trap 'printf "\\n\\033[1;31mAvbröts på rad %s. Se loggen %s\\033[0m\\n" "$LINENO" "$LOG" >&2' ERR
""")
    os_test = '*debian*|*ubuntu*' if deb else '*rhel*|*fedora*|*centos*|*rocky*|*almalinux*'
    w(f"""say "Kontrollerar operativsystemet"
. /etc/os-release
case " ${{ID:-}} ${{ID_LIKE:-}} " in
  {os_test}) ok "$PRETTY_NAME" ;;
  *) die "Skriptet är skapat för {'Debian/Ubuntu' if deb else 'RHEL/Rocky/Alma'}, men det här är $PRETTY_NAME. Skapa ett nytt skript i panelen med rätt operativsystem." ;;
esac
""")
    if deb:
        w(f"""say "Installerar paket"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >>"$LOG"
apt-get install -y -q {_packages(o)} >>"$LOG"
ok "paketen är installerade (logg: $LOG)"
""")
    else:
        w(f"""say "Installerar paket"
dnf install -y -q {_packages(o)} >>"$LOG"
ok "paketen är installerade (logg: $LOG)"
""")
    if db == "mysql":
        w("""systemctl enable --now mariadb >>"$LOG" 2>&1
ok "MariaDB körs"
""")
    elif db == "postgresql":
        if not deb:
            w("""if [[ ! -f /var/lib/pgsql/data/PG_VERSION ]]; then
  postgresql-setup --initdb >>"$LOG"
fi
# FreeRADIUS och panelen ansluter med lösenord över 127.0.0.1, men RHEL använder ident som standard
HBA=/var/lib/pgsql/data/pg_hba.conf
sed -i -E 's/^(host[[:space:]]+all[[:space:]]+all[[:space:]]+(127\\.0\\.0\\.1\\/32|::1\\/128)[[:space:]]+)ident/\\1scram-sha-256/' "$HBA"
""")
        w("""systemctl enable --now postgresql >>"$LOG" 2>&1
systemctl reload postgresql >>"$LOG" 2>&1 || true
ok "PostgreSQL körs"
""")
    w("""say "Säkerhetskopierar FreeRADIUS-konfigurationen"
BACKUP="$CONF.bak-$(date +%Y%m%d-%H%M%S)"
cp -a "$CONF" "$BACKUP"
ok "kopia: $BACKUP"
""")
    imp = {"mysql": 'mysql < "$SCHEMA"',
           "postgresql": 'chmod 644 "$SCHEMA"\nrunuser -u postgres -- psql -q -v ON_ERROR_STOP=1 -f "$SCHEMA" >>"$LOG"',
           "sqlite": 'install -d -o "$GRP" -g "$GRP" -m 770 "$(dirname "$SQLITE_PATH")"\nsqlite3 "$SQLITE_PATH" < "$SCHEMA"\n'
                     'chown "$GRP:$GRP" "$SQLITE_PATH"\nchmod 660 "$SQLITE_PATH"'}[db]
    w(f"""say "Skapar databasen"
SCHEMA=$(mktemp /tmp/radius_schema.XXXXXX.sql)
cat > "$SCHEMA" <<'RADIUS_PANEL_SQL'
{sql.rstrip()}
RADIUS_PANEL_SQL
{imp}
rm -f "$SCHEMA"
ok "tabellerna finns"
""")
    w(f"""say "Kopplar FreeRADIUS till databasen"
cat > "$CONF/mods-available/sql" <<'RADIUS_PANEL_SQLMOD'
{_sql_module_file(o)}
RADIUS_PANEL_SQLMOD
chown root:"$GRP" "$CONF/mods-available/sql"
chmod 640 "$CONF/mods-available/sql"
ln -sfn ../mods-available/sql "$CONF/mods-enabled/sql"
ok "mods-available/sql är skriven och aktiverad"
""")
    if o["nopass"] and o["postauth"]:
        w(f"""Q="$CONF/mods-config/sql/main/$DIALECT/queries.conf"
if grep -q "'%{{%{{User-Password}}:-%{{Chap-Password}}}}'" "$Q"; then
  sed -i "s/'%{{%{{User-Password}}:-%{{Chap-Password}}}}'/''/" "$Q"
  echo "# RADIUS-panel-nopass: post-auth sparar inte lösenordet" >> "$Q"
  ok "lösenord sparas inte i {T['radpostauth']}"
elif grep -q "RADIUS-panel-nopass" "$Q" || ! grep -q "User-Password" "$Q"; then
  ok "lösenord sparas inte i {T['radpostauth']}"
else
  warn "Hittade inte lösenordsfältet i $Q. Kontrollera post-auth-frågan för hand."
fi
""")
    w("""say "Aktiverar sql i sites-available/default"
D="$CONF/sites-available/default"
I="$CONF/sites-available/inner-tunnel"
SNIP=$(mktemp)
for sec in authorize accounting post-auth; do
  in_section "$D" "$sec" '^[[:space:]]*-?sql[[:space:]]*$' || warn "sql saknas i $sec i $D. Lägg till raden -sql för hand."
done
""")
    if o["simul"]:
        w("""for f in "$D" "$I"; do
  sed -i '/^session {/,/^}/ s/^\\([[:space:]]*\\)#\\([[:space:]]*\\)sql[[:space:]]*$/\\1\\2sql/' "$f"
  if ! in_section "$f" session '^[[:space:]]*-?sql[[:space:]]*$'; then
    printf '\\tsql\\t# RADIUS-panel: Simultaneous-Use\\n' > "$SNIP"; ins_after "$f" '^session [{]' "$SNIP"
  fi
done
ok "sql i session (Simultaneous-Use)"
""")
    if o["macnorm"]:
        w("""for sec in authorize preacct; do
  sed -i "/^$sec {/,/^}/ s/^\\([[:space:]]*\\)#\\([[:space:]]*\\)rewrite_calling_station_id/\\1\\2rewrite_calling_station_id/" "$D"
  if ! in_section "$D" "$sec" '^[[:space:]]*rewrite_calling_station_id'; then
    printf '\\trewrite_calling_station_id\\t# RADIUS-panel: MAC som AA-BB-CC-DD-EE-FF\\n' > "$SNIP"; ins_after "$D" "^$sec [{]" "$SNIP"
  fi
done
ok "MAC-adresser normaliseras (rewrite_calling_station_id)"
""")
    if o["eaptls"]:
        w(f"""if ! grep -q "RADIUS-panel: EAP-TLS" "$D"; then
  cat > "$SNIP" <<'RADIUS_PANEL_SNIP'
{TLS_SNIPPET}
RADIUS_PANEL_SNIP
  ins_after "$D" '^post-auth [{{]' "$SNIP"
fi
ok "EAP-TLS hämtar attribut och spärr från SQL i post-auth"
""")
    if o["nasid"] and o["acct"]:
        w(f"""if ! grep -q "RADIUS-panel: spara NAS-Identifier" "$D"; then
  cat > "$SNIP" <<'RADIUS_PANEL_SNIP'
{NASID_SNIPPET.replace('@ACCT@', T['radacct'])}
RADIUS_PANEL_SNIP
  ins_end "$D" accounting "$SNIP"
fi
ok "NAS-Identifier sparas i {T['radacct']}"
""")
    if o["peap"]:
        w("""sed -i '/^post-auth {/,/^}/ s/^\\([[:space:]]*\\)if (0) {/\\1if (1) {/' "$I"
if in_section "$I" post-auth 'outer\\.session-state'; then ok "inner-tunnel skickar svarsattribut ut ur tunneln"
else warn "Hittade inte blocket med outer.session-state i $I. Se guiden i panelen."; fi
""")
    w('rm -f "$SNIP"\n')
    if eap_on:
        crl = ""
        if o["crl"]:
            crl = f"""  if compgen -G "$CERTS/crl/*.pem" > /dev/null; then
    install -d -m 750 -o root -g "$GRP" {_sq(P['@CRLDIR@'])}
    cp "$CERTS"/crl/*.pem {_sq(P['@CRLDIR@'])}/
    openssl rehash {_sq(P['@CRLDIR@'])} >>"$LOG" 2>&1 || c_rehash {_sq(P['@CRLDIR@'])} >>"$LOG"
    chown -R root:"$GRP" {_sq(P['@CRLDIR@'])}
    ok "CRL installerad"
  else
    warn "certs/crl/*.pem saknas. check_crl är påslaget och FreeRADIUS nekar klientcertifikat tills CRL finns."
  fi
"""
        w(f"""say "Certifikat och EAP"
if [[ -f "$CERTS/server.pem" && -f "$CERTS/server.key" && -f "$CERTS/ca.pem" ]]; then
  install -d -m 750 -o root -g "$GRP" {_sq(P['@CERTDIR@'])}
  install -m 644 -o root -g "$GRP" "$CERTS/server.pem" {_sq(P['@CERT@'])}
  install -m 640 -o root -g "$GRP" "$CERTS/server.key" {_sq(P['@KEY@'])}
  install -m 644 -o root -g "$GRP" "$CERTS/ca.pem" {_sq(P['@CA@'])}
  openssl verify -CAfile {_sq(P['@CA@'])} {_sq(P['@CERT@'])} >>"$LOG" 2>&1 && ok "servercertifikatet verifieras mot CA" || warn "servercertifikatet verifieras inte mot ca.pem. Kontrollera kedjan."
{crl}  cat > "$CONF/mods-available/eap" <<'RADIUS_PANEL_EAP'
{_eap_module_file(o, P)}
RADIUS_PANEL_EAP
  chown root:"$GRP" "$CONF/mods-available/eap"
  ln -sfn ../mods-available/eap "$CONF/mods-enabled/eap"
  ok "mods-available/eap är skriven"
else
  warn "certs/server.pem, server.key eller ca.pem saknas. EAP behåller standardinställningarna. Lägg filerna i certs/ och kör skriptet igen."
fi
""")
    w("""say "Brandvägg"
""" + ("""if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow 1812:1813/udp >>"$LOG"; ok "ufw släpper UDP 1812–1813"
else ok "ufw är inte aktivt"; fi
""" if deb else """if systemctl is-active -q firewalld; then
  firewall-cmd -q --permanent --add-service=radius && firewall-cmd -q --reload; ok "firewalld släpper RADIUS"
else ok "firewalld är inte aktivt"; fi
"""))
    if o["cleanup"] and (o["acct"] or o["postauth"]):
        w(f"""say "Rensning av gammal historik"
cat > /etc/cron.daily/radius-panel-cleanup <<'RADIUS_PANEL_CRON'
#!/bin/sh
# RADIUS-panel: tar bort historik äldre än {o['keepdays']} dagar och stänger sessioner utan uppdatering på ett dygn
{_cleanup_cmd(o)}
{chr(10).join(_cleanup_sql(o))}
SQL
RADIUS_PANEL_CRON
chmod 755 /etc/cron.daily/radius-panel-cleanup
ok "dagligt jobb: /etc/cron.daily/radius-panel-cleanup"
""")
    if o["service"]:
        after = {"mysql": " mariadb.service", "postgresql": " postgresql.service", "sqlite": ""}[db]
        w(f"""say "RADIUS-panel som tjänst"
if [[ -f "$SRC/radius_panel.py" ]]; then
  id radpanel >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin radpanel
""" + ('  usermod -aG "$GRP" radpanel\n' if db == "sqlite" else "") + f"""  install -d -o radpanel -g radpanel -m 750 "$PANEL_DIR"
  install -o radpanel -g radpanel -m 640 "$SRC/radius_panel.py" "$PANEL_DIR/radius_panel.py"
  cat > /etc/systemd/system/radius-panel.service <<'RADIUS_PANEL_UNIT'
[Unit]
Description=RADIUS-panel
After=network-online.target{after}

[Service]
User=radpanel
WorkingDirectory=/opt/radius-panel
ExecStart=/usr/bin/python3 /opt/radius-panel/radius_panel.py
Restart=on-failure

[Install]
WantedBy=multi-user.target
RADIUS_PANEL_UNIT
  SYSTEMCTL=$(command -v systemctl); FRBIN=$(command -v "$SVC" || echo "/usr/sbin/$SVC")
  {{ echo "# RADIUS-panel: låter panelen kontrollera konfigurationen och starta om FreeRADIUS"
    echo "radpanel ALL=(root) NOPASSWD: $SYSTEMCTL restart $SVC, $FRBIN -XC"; }} > /etc/sudoers.d/radius-panel.tmp
  if visudo -cqf /etc/sudoers.d/radius-panel.tmp; then
    chmod 440 /etc/sudoers.d/radius-panel.tmp && mv /etc/sudoers.d/radius-panel.tmp /etc/sudoers.d/radius-panel
    ok "panelen får starta om $SVC (/etc/sudoers.d/radius-panel)"
  else
    rm -f /etc/sudoers.d/radius-panel.tmp; warn "sudoers-regeln godkändes inte av visudo. Omstart från panelen fungerar inte."
  fi
  systemctl daemon-reload
  systemctl enable -q radius-panel
  systemctl restart radius-panel
  ok "panelen körs på http://127.0.0.1:$PANEL_PORT (journalctl -u radius-panel)"
else
  warn "radius_panel.py saknas bredvid install.sh. Panelen installerades inte som tjänst."
fi
""")
    if o["https"]:
        w(f"""say "HTTPS med nginx"
if [[ -f "$CERTS/panel.pem" && -f "$CERTS/panel.key" ]]; then
  install -d -m 750 /etc/ssl/radius-panel
  install -m 644 "$CERTS/panel.pem" /etc/ssl/radius-panel/cert.pem
  install -m 600 "$CERTS/panel.key" /etc/ssl/radius-panel/key.pem
  cat > /etc/nginx/conf.d/radius-panel.conf <<RADIUS_PANEL_NGINX
server {{
    listen 443 ssl;
    server_name _;
    ssl_certificate     /etc/ssl/radius-panel/cert.pem;
    ssl_certificate_key /etc/ssl/radius-panel/key.pem;
    location / {{
        proxy_pass http://127.0.0.1:$PANEL_PORT;
        proxy_set_header Host \\$host;
        proxy_set_header X-Forwarded-For \\$remote_addr;
    }}
}}
RADIUS_PANEL_NGINX
""" + ("" if deb else "  setsebool -P httpd_can_network_connect 1 || true\n") + """  nginx -t >>"$LOG" 2>&1 && systemctl enable -q --now nginx && systemctl reload nginx && ok "nginx tar emot HTTPS på port 443" || warn "nginx -t misslyckades. Se $LOG."
""" + ("" if ADMIN_PASSWORD else '  warn "ADMIN_PASSWORD är tomt i radius_panel.py. Sätt ett lösenord, annars är panelen öppen för alla som når nginx."\n') + """else
  warn "certs/panel.pem eller panel.key saknas. nginx konfigurerades inte."
fi
""")
    if True:
        w("""# FreeRADIUS egna testcertifikat behövs om EAP-standardinställningarna används (RHEL skapar dem först vid start)
if [[ ! -f "$CONF/certs/server.pem" && -x "$CONF/certs/bootstrap" ]]; then
  (cd "$CONF/certs" && ./bootstrap >>"$LOG" 2>&1) || true
fi
""")
    if db == "sqlite" and not deb and SQLITE_PATH.startswith("/etc/"):
        w("""warn "SELinux: radiusd får normalt inte skriva under /etc. Flytta SQLite-filen till t.ex. /var/lib/radiusd/radius.db (SQLITE_PATH i radius_panel.py)."
""")
    w(f"""say "Kontrollerar FreeRADIUS-konfigurationen"
if {P['@BIN@']} -XC >"$LOG.check" 2>&1; then
  ok "konfigurationen är giltig"
else
  tail -n 25 "$LOG.check"
  die "FreeRADIUS godkänner inte konfigurationen (hela utskriften: $LOG.check). Återställ med:  rm -rf $CONF && mv $BACKUP $CONF"
fi
systemctl enable -q "$SVC"
systemctl restart "$SVC"
ok "$SVC är omstartad"
""")
    if o["sample"]:
        w("""say "Testar med radtest"
sleep 2
if radtest test test123 127.0.0.1 0 testing123 2>&1 | tee -a "$LOG" | grep -q "Access-Accept"; then
  ok "testanvändaren får Access-Accept"
else
  warn "radtest fick inte Access-Accept. Kör $SVC i felsökningsläge: systemctl stop $SVC && """ + P['@BIN@'] + """ -X"
fi
warn "Ta bort testanvändaren test (och NAS 127.0.0.1) i panelen när allt fungerar."
""")
    w(f"""say "Klart"
echo "    FreeRADIUS: systemctl status $SVC   |   felsökning: systemctl stop $SVC && {P['@BIN@']} -X"
echo "    Säkerhetskopia: $BACKUP"
echo "    Kvar att göra: konfigurera switchar och AP mot den här servern (se guiden i panelens databasflik)."
if (( ${{#TODO[@]}} )); then
  printf '\\n\\033[1;33mAtt kontrollera:\\033[0m\\n'
  for t in "${{TODO[@]}}"; do printf '  - %s\\n' "$t"; done
fi
""")
    return "\n".join(S)


# ─────────────────────────────── Disconnect (RFC 5176) ───────────────────────────────

ERROR_CAUSE = {201: "Residual Session Context Removed", 202: "Invalid EAP Packet", 401: "Unsupported Attribute",
               402: "Missing Attribute", 403: "NAS Identification Mismatch", 404: "Invalid Request", 405: "Unsupported Service",
               406: "Unsupported Extension", 407: "Invalid Attribute Value", 501: "Administratively Prohibited",
               502: "Request Not Routable (Proxy)", 503: "Session Context Not Found", 504: "Session Context Not Removable",
               505: "Other Proxy Processing Error", 506: "Resources Unavailable", 507: "Request Initiated",
               508: "Multiple Session Selection Unsupported"}
COA_NO_FRAMED = set()  # NAS devices that answered 401 to Framed-IP-Address (remembered until the panel restarts)
RADIUS_ATTR_NAMES = {1: "User-Name", 4: "NAS-IP-Address", 8: "Framed-IP-Address", 26: "Vendor-Specific", 31: "Calling-Station-Id",
                     32: "NAS-Identifier", 44: "Acct-Session-Id", 55: "Event-Timestamp", 95: "NAS-IPv6-Address"}
COA_MODES = {  # mode: (code, Cisco-AVPair, description)
    "disconnect": (40, None, "Disconnect-Request"),
    "reauth": (43, "subscriber:command=reauthenticate", "CoA reauthenticate"),
    "bounce": (43, "subscriber:command=bounce-host-port", "CoA bounce-host-port"),
}


def _ravp(t, v):
    v = v if isinstance(v, bytes) else str(v).encode()
    if len(v) > 253:
        v = v[:253]
    return bytes([t, len(v) + 2]) + v


def coa_secret(nasip):
    """Shared secret for a NAS: the nas table (exact or network), then COA_SECRETS, then COA_DEFAULT_SECRET."""
    rows = optional(lambda d: d.all(f"SELECT nasname, secret FROM {T['nas']}"), []) or []
    for r in rows:
        if str(r["nasname"]).strip() == nasip:
            return r["secret"], f"nas-tabellen ({r['nasname']})"
    try:
        ip = ipaddress.ip_address(nasip)
        for r in rows:
            try:
                if ip in ipaddress.ip_network(str(r["nasname"]).strip(), strict=False):
                    return r["secret"], f"nas-tabellen ({r['nasname']})"
            except ValueError:
                pass
    except ValueError:
        pass
    if nasip in COA_SECRETS:
        return COA_SECRETS[nasip], "COA_SECRETS"
    if COA_DEFAULT_SECRET:
        return COA_DEFAULT_SECRET, "COA_DEFAULT_SECRET"
    raise UserError(f"Ingen delad hemlighet hittades för {nasip}. Lägg till NAS:en under NAS-klienter eller i COA_SECRETS överst i filen.")


def send_coa(host, secret, code, attrs):
    """Sends a Disconnect/CoA-Request and returns (response code, Error-Cause, reply attributes)."""
    import socket
    sec = secret.encode()
    ident = secrets.randbelow(256)
    body = b"".join(attrs)
    if COA_MESSAGE_AUTHENTICATOR:
        body += bytes([80, 18]) + bytes(16)
    hdr = struct.pack("!BBH", code, ident, 20 + len(body))
    if COA_MESSAGE_AUTHENTICATOR:
        ma = hmac.new(sec, hdr + bytes(16) + body, hashlib.md5).digest()
        body = body[:-16] + ma
    auth = hashlib.md5(hdr + bytes(16) + body + sec).digest()
    pkt = hdr + auth + body
    fam, _, _, _, addr = socket.getaddrinfo(host, COA_PORT, proto=socket.IPPROTO_UDP)[0]
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(COA_TIMEOUT)
    try:
        for _ in range(COA_RETRIES + 1):
            s.sendto(pkt, addr)
            deadline = time.time() + COA_TIMEOUT
            while time.time() < deadline:
                try:
                    data, src = s.recvfrom(4096)
                except OSError:
                    break
                if len(data) < 20 or data[1] != ident:
                    continue
                rlen = struct.unpack("!H", data[2:4])[0]
                data = data[:rlen]
                if hashlib.md5(data[:4] + auth + data[20:] + sec).digest() != data[4:20]:
                    raise UserError(f"Svaret från {host} hade fel autentisering. Den delade hemligheten stämmer troligen inte.")
                rattrs, i, cause = [], 20, None
                while i + 2 <= len(data):
                    t, ln = data[i], data[i + 1]
                    if ln < 2:
                        break
                    v = data[i + 2:i + ln]
                    if t == 101 and len(v) == 4:
                        cause = struct.unpack("!I", v)[0]
                    rattrs.append((t, v))
                    i += ln
                return data[0], cause, rattrs
    finally:
        s.close()
    raise UserError(f"Inget svar från {host}:{COA_PORT} efter {COA_RETRIES + 1} försök. Kontrollera att NAS:en tar emot CoA "
                    f"(Cisco: 'aaa server radius dynamic-author' med client för RADIUS-servern) och att brandväggen släpper UDP {COA_PORT}.")


def deauth_session(d, actor):
    mode = d.get("mode", "disconnect")
    if mode not in COA_MODES:
        raise UserError("Okänt läge för avautentisering.")
    with Db() as db:
        nid = ", nasidentifier" if has_col("radacct", "nasidentifier") else ""
        s = db.one(f"SELECT radacctid, acctsessionid, username, nasipaddress, callingstationid, framedipaddress, acctstoptime{nid} "
                   f"FROM {T['radacct']} WHERE radacctid = ?", [_int(d.get("id"), 0, 0, 2 ** 62)])
    if not s:
        raise UserError("Sessionen finns inte.")
    if s["acctstoptime"]:
        raise UserError("Sessionen är redan avslutad.")
    nasip = str(s["nasipaddress"]).split("/")[0]
    secret, src = coa_secret(nasip)
    code, avp, label = COA_MODES[mode]
    items = []  # (name, encoded attribute, optional)

    def add(t, v, label, opt=False):
        items.append((label, _ravp(t, v), opt))
    if s["username"]:
        add(1, s["username"], "User-Name")
    if s["acctsessionid"]:
        add(44, s["acctsessionid"], "Acct-Session-Id")
    try:
        add(4, ipaddress.IPv4Address(nasip).packed, "NAS-IP-Address")
    except ValueError:
        try:
            add(95, ipaddress.IPv6Address(nasip).packed, "NAS-IPv6-Address")
        except ValueError:
            pass
    nasid, nasid_src = nasid_resolver()(s)
    if COA_SEND_NAS_IDENTIFIER and nasid:
        add(32, nasid, "NAS-Identifier")
    if s["callingstationid"]:
        add(31, s["callingstationid"], "Calling-Station-Id")
    if COA_SEND_FRAMED_IP and s["framedipaddress"] and nasip not in COA_NO_FRAMED:
        try:
            add(8, ipaddress.IPv4Address(str(s["framedipaddress"]).split("/")[0]).packed, "Framed-IP-Address", True)
        except ValueError:
            pass
    if COA_SEND_EVENT_TIMESTAMP:
        add(55, struct.pack("!I", int(time.time())), "Event-Timestamp")
    if avp:
        add(26, struct.pack("!I", 9) + bytes([1, len(avp) + 2]) + avp.encode(), "Cisco-AVPair")
    note = ""
    while True:
        sent = [n for n, _, _ in items]
        rcode, cause, rattrs = send_coa(nasip, secret, code, [a for _, a, _ in items])
        if rcode in (42, 45) and cause == 401 and any(o for _, _, o in items):
            dropped = [n for n, _, o in items if o]
            items = [x for x in items if not x[2]]
            COA_NO_FRAMED.add(nasip)
            note = f"{', '.join(dropped)} togs bort efter 401 Unsupported Attribute. Panelen kommer ihåg det för {nasip}."
            continue
        break
    ok = rcode in (41, 44)
    name = {41: "Disconnect-ACK", 42: "Disconnect-NAK", 44: "CoA-ACK", 45: "CoA-NAK"}.get(rcode, f"kod {rcode}")
    cause_txt = f"{cause} {ERROR_CAUSE.get(cause, '')}".strip() if cause else ""
    flagged = [RADIUS_ATTR_NAMES.get(t, f"attribut {t}") for t, _ in rattrs if t not in (80, 101, 18)]
    audit(actor, "avautentisering" if ok else "avautentisering nekad", s["username"] or "-",
          f"{label} till {nasip}:{COA_PORT}, svar {name}{', ' + cause_txt if cause_txt else ''}, radacctid {s['radacctid']}, "
          f"attribut: {', '.join(sent)}{'. ' + note if note else ''}")
    if not ok:
        hint = {503: " Sessionen finns troligen inte längre på NAS:en. Du kan markera den som avslutad.",
                403: " NAS-Identifier eller NAS-IP-Address stämmer inte med NAS:en.",
                401: (f" NAS:en pekade ut: {', '.join(flagged)}." if flagged else " NAS:en sa inte vilket attribut.") +
                     " Stäng av attributet med COA_SEND_* överst i filen.",
                402: "" if nasid else " NAS-Identifier saknas, och vissa NAS:er (t.ex. UniFi) kräver det."}.get(cause, "")
        raise UserError(f"NAS:en svarade {name}" + (f" ({cause_txt})." if cause_txt else ".") + hint +
                        (f" {note}" if note else "") + f" Skickat: {', '.join(sent)}.")
    return {"ok": True, "reply": name, "nas": nasip, "secretFrom": src, "sent": sent, "nasidFrom": nasid_src, "note": note}


# ─────────────────────────────── Restarting FreeRADIUS ───────────────────────────────

RLOCK = threading.Lock()
NAS_CHANGED = [0.0]        # when a NAS client was last changed in the panel (epoch), to show that a restart is needed
SUDO_DENIED = ("password is required", "a terminal is required", "not allowed to execute", "may not run sudo",
               "is not in the sudoers file", "no tty present", "kräver ett lösenord", "finns inte i sudoers")


def _priv(cmd):
    """Drops the sudo prefix (and its options) when the panel already runs as root."""
    cmd = [str(c) for c in cmd]
    if cmd and cmd[0] == "sudo" and hasattr(os, "geteuid") and os.geteuid() == 0:
        cmd = cmd[1:]
        while cmd and cmd[0].startswith("-"):
            cmd = cmd[1:]
    return cmd


def _runcmd(cmd, timeout):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        return 127, f"{cmd[0]}: kommandot finns inte"
    except subprocess.TimeoutExpired:
        return 124, f"{cmd[0]}: inget svar efter {timeout} sekunder"
    return p.returncode, (p.stdout + "\n" + p.stderr).strip()


def _which(prog, fallback):
    return shutil.which(prog, path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin:/usr/bin:/bin") or fallback


def sudoers_rule():
    try:
        import pwd
        user = pwd.getpwuid(os.geteuid()).pw_name
    except Exception:
        user = "radpanel"
    cmds = []
    if FR_RESTART_COMMAND:
        c = [x for x in FR_RESTART_COMMAND if x not in ("sudo", "-n")]
        cmds.append(" ".join([_which(c[0], "/usr/bin/" + c[0])] + c[1:]))
    if FR_CHECK_COMMAND:
        c = [x for x in FR_CHECK_COMMAND if x not in ("sudo", "-n")]
        cmds.append(" ".join([_which(c[0], "/usr/sbin/" + c[0])] + c[1:]))
    return f"{user} ALL=(root) NOPASSWD: " + ", ".join(cmds)


def fr_status():
    st = {"enabled": bool(FR_RESTART_COMMAND), "service": FR_SERVICE, "state": "unknown", "load": "", "since": None,
          "needsRestart": False, "nasChanged": NAS_CHANGED[0] or None}
    if not shutil.which("systemctl"):
        return st
    rc, out = _runcmd(["systemctl", "show", "-p", "LoadState", "-p", "ActiveState", "-p", "ActiveEnterTimestampMonotonic",
                       "--", FR_SERVICE + ".service"], 10)
    kv = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
    st["load"], st["state"] = kv.get("LoadState", ""), kv.get("ActiveState", "unknown")
    if st["load"] == "not-found":
        st["state"] = "not-found"
    try:
        mono = int(kv.get("ActiveEnterTimestampMonotonic", "0")) / 1e6
        if mono and st["state"] in ("active", "reloading"):
            st["since"] = round(time.time() - (time.clock_gettime(time.CLOCK_MONOTONIC) - mono))
    except (ValueError, AttributeError, OSError):
        pass
    st["needsRestart"] = bool(NAS_CHANGED[0] and st["since"] and NAS_CHANGED[0] > st["since"])
    return st


def _tail(out, n=14):
    lines = [ln for ln in out.splitlines() if ln.strip()]
    return "\n".join(lines[-n:])


def _fail(msg, out, cmd):
    r = {"ok": False, "error": msg, "output": _tail(out)}
    if cmd and cmd[0] == "sudo" and any(s in out.lower() for s in SUDO_DENIED):
        r["error"] = ("Panelen saknar behörighet att köra kommandot. Lägg till regeln nedan i /etc/sudoers.d/radius-panel "
                      "med sudo visudo -f /etc/sudoers.d/radius-panel och försök igen.")
        r["hint"] = sudoers_rule()
    return r


def fr_restart(actor):
    if not FR_RESTART_COMMAND:
        raise UserError("Omstart från panelen är avstängd. Sätt FR_RESTART_COMMAND överst i radius_panel.py.")
    if not RLOCK.acquire(blocking=False):
        raise UserError("FreeRADIUS startas redan om.")
    try:
        if FR_CHECK_COMMAND:
            rc, out = _runcmd(_priv(FR_CHECK_COMMAND), 60)
            if rc != 0:
                audit(actor, "omstart av FreeRADIUS avbruten", FR_SERVICE, "konfigurationen godkändes inte")
                return _fail("Konfigurationen godkändes inte, så FreeRADIUS startades inte om. Rätta felet nedan och försök igen.",
                             out, FR_CHECK_COMMAND)
        rc, out = _runcmd(_priv(FR_RESTART_COMMAND), 90)
        if rc != 0:
            audit(actor, "omstart av FreeRADIUS misslyckades", FR_SERVICE)
            return _fail("Omstarten misslyckades.", out, FR_RESTART_COMMAND)
        time.sleep(1.5)
        st = fr_status()
        if st["state"] not in ("active", "activating", "reloading", "unknown"):
            audit(actor, "omstart av FreeRADIUS misslyckades", FR_SERVICE, st["state"])
            return {"ok": False, "error": f"FreeRADIUS är inte igång efter omstarten (status {st['state']}). Se journalctl -u {FR_SERVICE}.",
                    "output": ""}
        audit(actor, "FreeRADIUS omstartad", FR_SERVICE)
        return dict(st, ok=True)
    finally:
        RLOCK.release()


def nas_changed(result):
    NAS_CHANGED[0] = time.time()
    return result


# ─────────────────────────────── Default rule (catch-all) ───────────────────────────────

CATCHALL_MAB = [("Service-Type", "==", "Call-Check"), ("Auth-Type", ":=", "Accept")]


def get_catchall():
    g = DEFAULT_PROFILE_GROUP
    with Db() as db:
        chk = db.all(f"SELECT attribute, op, value FROM {T['radgroupcheck']} WHERE groupname = ? ORDER BY id", [g])
        rep = db.all(f"SELECT attribute, op, value FROM {T['radgroupreply']} WHERE groupname = ? ORDER BY id", [g])
        on = db.val(f"SELECT COUNT(*) FROM {T['radusergroup']} WHERE username = ? AND groupname = ?", [DEFAULT_PROFILE, g])
    accept = any(r["attribute"] == "Auth-Type" and str(r["value"]).lower() == "accept" for r in chk)
    extra = [r for r in chk if not (accept and (r["attribute"], r["op"], r["value"]) in CATCHALL_MAB)]
    return {"enabled": bool(on), "mode": "accept-mab" if accept else "attrs", "check": extra, "reply": rep,
            "exists": bool(chk or rep), "profile": DEFAULT_PROFILE, "group": g, "snippet": f'default_user_profile = "{DEFAULT_PROFILE}"'}


def save_catchall(d, actor):
    mode = d.get("mode")
    if mode not in ("accept-mab", "attrs"):
        raise UserError("Välj ett läge för standardregeln.")
    extra = clean_rows(d.get("check"), CHECK_OPS, "Extra villkor")
    reply = clean_rows(d.get("reply"), REPLY_OPS, "Svarsattribut")
    if any(a == "Auth-Type" for a, _, _ in extra):
        raise UserError("Auth-Type sätts av läget och kan inte läggas till som extra villkor.")
    enabled = bool(d.get("enabled"))
    if enabled and mode == "attrs" and not reply:
        raise UserError("Läget Endast standardattribut behöver minst ett svarsattribut.")
    check = (CATCHALL_MAB if mode == "accept-mab" else []) + extra
    g = DEFAULT_PROFILE_GROUP
    fixed = 0
    with Db() as db:
        db.run(f"DELETE FROM {T['radgroupcheck']} WHERE groupname = ?", [g])
        db.run(f"DELETE FROM {T['radgroupreply']} WHERE groupname = ?", [g])
        db.run(f"DELETE FROM {T['radusergroup']} WHERE username = ? AND groupname = ?", [DEFAULT_PROFILE, g])
        for a, o, v in check:
            db.run(f"INSERT INTO {T['radgroupcheck']} (groupname, attribute, op, value) VALUES (?, ?, ?, ?)", [g, a, o, v])
        for a, o, v in reply:
            db.run(f"INSERT INTO {T['radgroupreply']} (groupname, attribute, op, value) VALUES (?, ?, ?, ?)", [g, a, o, v])
        if enabled:
            db.run(f"INSERT INTO {T['radusergroup']} (username, groupname, priority) VALUES (?, ?, ?)", [DEFAULT_PROFILE, g, 0])
            # Disabled users get Fall-Through := No so the default rule does not override Auth-Type := Reject
            for r in db.all(f"SELECT DISTINCT username FROM {T['radcheck']} WHERE attribute = 'Auth-Type' AND value = 'Reject'"):
                if not db.val(f"SELECT COUNT(*) FROM {T['radreply']} WHERE username = ? AND attribute = 'Fall-Through'", [r["username"]]):
                    db.run(f"INSERT INTO {T['radreply']} (username, attribute, op, value) VALUES (?, ?, ?, ?)",
                           [r["username"], *FALLTHROUGH_NO])
                    fixed += 1
    audit(actor, "standardregel " + ("på" if enabled else "av"), g,
          "; ".join(p for p in ["släpp in okända MAB-klienter" if mode == "accept-mab" else "endast standardattribut",
                                "villkor: " + rows_text(extra) if extra else "", "svar: " + rows_text(reply) if reply else "",
                                f"{fixed} spärrade användare skyddade med Fall-Through" if fixed else ""] if p))
    return {"ok": True, "fixed": fixed}


# ─────────────────────────────── Login ───────────────────────────────

SESS = {}
SLOCK = threading.Lock()


def new_session():
    tok = secrets.token_urlsafe(32)
    with SLOCK:
        SESS[tok] = time.time() + SESSION_HOURS * 3600
    return tok


# ─────────────────────────────── HTTP ───────────────────────────────

def jdefault(o):
    if isinstance(o, datetime):
        return o.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(o, date):
        return o.isoformat()
    if isinstance(o, decimal.Decimal):
        return int(o) if o == o.to_integral_value() else float(o)
    if isinstance(o, (bytes, bytearray, memoryview)):
        return bytes(o).decode("utf-8", "replace")
    return str(o)


class H(http.server.BaseHTTPRequestHandler):
    server_version = "RadiusPanel"
    sys_version = ""

    def log_message(self, fmt, *a):
        sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % a))

    def lang(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("lang", [""])[0]
        v = (self.headers.get("X-Lang") or q or LANGUAGE).lower()[:2]
        return v if v in ("en", "sv") else "en"

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, dict) and isinstance(body.get("error"), str) and self.lang() == "en":
            body = dict(body, error=tr_msg(body["error"]))
        if not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body, default=jdefault, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _token(self):
        c = http.cookies.SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return None
        m = c.get("radpanel")
        return m.value if m else None

    def actor(self):
        if not ADMIN_PASSWORD:
            return "lokal"
        tok = self._token()
        with SLOCK:
            exp = SESS.get(tok or "")
            if exp and exp > time.time():
                return ADMIN_USER
            SESS.pop(tok or "", None)
        return None

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path in ("/", "/index.html"):
            dl = LANGUAGE if LANGUAGE in ("en", "sv") else "en"
            return self._send(200, HTML.replace('<html lang="sv">', f'<html lang="{dl}" data-default-lang="{dl}">', 1).encode(), "text/html; charset=utf-8")
        if u.path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if not u.path.startswith("/api/"):
            return self._send(404, {"error": "Sidan finns inte."})
        who = self.actor()
        if u.path == "/api/config":
            return self._send(200, {
                "auth": bool(ADMIN_PASSWORD), "loggedIn": bool(who), "user": who,
                "db": {"type": DBT, "name": SQLITE_PATH if DBT == "sqlite" else f"{DB_NAME}@{DB_HOST}:{DB_PORT}"},
                "pwTypes": PW_CREATE, "defaultPwType": DEFAULT_PASSWORD_TYPE, "defaultNasType": DEFAULT_NAS_TYPE,
                "checkOps": CHECK_OPS, "replyOps": REPLY_OPS, "coaPort": COA_PORT,
                "profile": DEFAULT_PROFILE, "profileGroup": DEFAULT_PROFILE_GROUP,
                "frRestart": bool(FR_RESTART_COMMAND), "frService": FR_SERVICE,
                "userinfo": bool(who) and has_col("userinfo", "username"),
                "lang": self.lang(), "i18n": {"exact": TR_EN, "pat": TR_PAT} if self.lang() == "en" else None})
        if not who:
            return self._send(401, {"error": "Inloggning krävs."})
        routes = {
            "/api/overview": lambda: overview(qs.get("range", "24h")),
            "/api/users": lambda: list_users(qs.get("q", "")),
            "/api/user": lambda: get_user(qs.get("name", "")),
            "/api/groups": lambda: list_groups(),
            "/api/group": lambda: get_group(qs.get("name", "")),
            "/api/nas": lambda: list_nas(),
            "/api/sessions": lambda: list_sessions(qs),
            "/api/postauth": lambda: list_postauth(qs),
            "/api/audit": lambda: read_audit(self.lang()),
            "/api/dbstatus": lambda: db_status(),
            "/api/guide": lambda: (tr_guide if self.lang() == "en" else (lambda g: g))(eap_guide(guide_opts(qs))),
            "/api/catchall": lambda: get_catchall(),
            "/api/radius/status": lambda: fr_status(),
        }
        if u.path == "/api/schema":
            if qs.get("dialect") and not qs.get("db"):
                qs["db"] = qs["dialect"]
            o = guide_opts(qs)
            try:
                sql = schema_sql(o["db"], bool(o["create"]), bool(o["drop"]), o)
            except UserError as e:
                return self._send(400, {"error": str(e)})
            extra = {"Content-Disposition": f'attachment; filename="radius_schema_{o["db"]}.sql"'} if qs.get("download") else None
            if self.lang() == "en":
                sql = tr_doc(sql)
            return self._send(200, sql.encode(), "text/plain; charset=utf-8", extra)
        if u.path == "/api/install.sh":
            if qs.get("dialect") and not qs.get("db"):
                qs["db"] = qs["dialect"]
            o = guide_opts(qs)
            try:
                txt_ = install_sh(o)
            except UserError as e:
                return self._send(400, {"error": str(e)})
            extra = {"Content-Disposition": 'attachment; filename="install.sh"'} if qs.get("download") else None
            if self.lang() == "en":
                txt_ = tr_doc(txt_)
            return self._send(200, txt_.encode(), "text/plain; charset=utf-8", extra)
        if u.path == "/api/audit/download":
            data = open(AUDIT_LOG, "rb").read() if os.path.exists(AUDIT_LOG) else b""
            return self._send(200, data, "text/plain; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="radius_audit.log"'})
        fn = routes.get(u.path)
        if not fn:
            return self._send(404, {"error": "Okänt anrop."})
        self._run(fn)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if self.headers.get("X-Requested-With") != "radpanel":
            return self._send(403, {"error": "Saknar X-Requested-With."})
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > 1_000_000:
                return self._send(413, {"error": "För stor förfrågan."})
            d = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(d, dict):
                raise ValueError
        except ValueError:
            return self._send(400, {"error": "Ogiltig JSON."})
        if u.path == "/api/login":
            if not ADMIN_PASSWORD:
                return self._send(200, {"ok": True})
            ok_u = hmac.compare_digest(str(d.get("user", "")).encode(), ADMIN_USER.encode())
            ok_p = hmac.compare_digest(str(d.get("password", "")).encode(), ADMIN_PASSWORD.encode())
            if not (ok_u and ok_p):
                time.sleep(1.0)
                audit(str(d.get("user", ""))[:64] or "-", "misslyckad inloggning", self.client_address[0])
                return self._send(401, {"error": "Fel användarnamn eller lösenord."})
            tok = new_session()
            audit(ADMIN_USER, "inloggning", self.client_address[0])
            return self._send(200, {"ok": True}, extra={
                "Set-Cookie": f"radpanel={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_HOURS * 3600}"})
        if u.path == "/api/logout":
            with SLOCK:
                SESS.pop(self._token() or "", None)
            return self._send(200, {"ok": True}, extra={"Set-Cookie": "radpanel=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
        who = self.actor()
        if not who:
            return self._send(401, {"error": "Inloggning krävs."})
        routes = {
            "/api/user/save": lambda: {"name": save_user(d, who)},
            "/api/user/delete": lambda: delete_user(d, who),
            "/api/group/save": lambda: {"name": save_group(d, who)},
            "/api/group/delete": lambda: delete_group(d, who),
            "/api/nas/save": lambda: nas_changed(save_nas(d, who)),
            "/api/nas/delete": lambda: nas_changed(delete_nas(d, who)),
            "/api/radius/restart": lambda: fr_restart(who),
            "/api/session/close": lambda: close_session(d, who),
            "/api/session/deauth": lambda: deauth_session(d, who),
            "/api/catchall/save": lambda: save_catchall(d, who),
        }
        fn = routes.get(u.path)
        if not fn:
            return self._send(404, {"error": "Okänt anrop."})
        self._run(fn)

    def _run(self, fn):
        try:
            r = fn()
            self._send(200, r if r is not None else {"ok": True})
        except UserError as e:
            self._send(400, {"error": str(e)})
        except Exception as e:
            sys.stderr.write(f"Error: {type(e).__name__}: {e}\n")
            self._send(500, {"error": f"Databasfel: {e}"})


HTML = r"""<!doctype html><html lang="sv"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RADIUS-panel</title>
<script>try{var L=localStorage.getItem("rp-lang")||document.documentElement.dataset.defaultLang||"en";document.documentElement.lang=L;document.documentElement.dataset.lang=L}catch(e){}
try{var t=localStorage.getItem("rp-theme");if(t==="light"||t==="dark")document.documentElement.dataset.theme=t}catch(e){}</script>
<style>
html[data-lang="en"]:not(.trready) body{visibility:hidden}
:root{
 --bg:#eef2f1;--surface:#fff;--surface-2:#f5f8f7;--sunken:#e5ebe9;--ink:#13201e;--ink-2:#34433f;--muted:#5c6c68;--line:#d2dbd8;--line-2:#e4eae8;
 --accent:#0d6a63;--accent-ink:#fff;--accent-soft:#dcefec;
 --grp:#6a4eb6;--grp-soft:#eeeaf5;--nas:#1d61c2;--nas-soft:#e2ecfa;
 --ok:#16774f;--warn:#9a5b00;--bad:#b3243b;--bad-ink:#fff;--gone:#7c8986;
 --ok-soft:#e0f1e9;--warn-soft:#fbefd8;--bad-soft:#f9e2e6;--gone-soft:#eceff0;
 --c-acc:#16774f;--c-rej:#b3243b;
 --pop:0 14px 34px -10px rgba(14,30,28,.30),0 2px 6px rgba(14,30,28,.08);
 --r-s:6px;--r-m:10px;--r-l:14px;color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){
 --bg:#0d1312;--surface:#141c1b;--surface-2:#19221f;--sunken:#0a0f0e;--ink:#e3ebe8;--ink-2:#c4d1cd;--muted:#8fa19c;--line:#2a3633;--line-2:#1f2a27;
 --accent:#4cc0b3;--accent-ink:#062320;--accent-soft:#16332f;
 --grp:#ab93ee;--grp-soft:#242036;--nas:#6ea7f5;--nas-soft:#16243a;
 --ok:#5fcc98;--warn:#f0b64d;--bad:#ff8497;--bad-ink:#2b0a11;--gone:#7f8f8b;
 --ok-soft:#13302a;--warn-soft:#342914;--bad-soft:#3a1820;--gone-soft:#1d2624;
 --c-acc:#3aa679;--c-rej:#e0607a;
 --pop:0 16px 40px -10px rgba(0,0,0,.7),0 2px 6px rgba(0,0,0,.4);color-scheme:dark}}
:root[data-theme="dark"]{
 --bg:#0d1312;--surface:#141c1b;--surface-2:#19221f;--sunken:#0a0f0e;--ink:#e3ebe8;--ink-2:#c4d1cd;--muted:#8fa19c;--line:#2a3633;--line-2:#1f2a27;
 --accent:#4cc0b3;--accent-ink:#062320;--accent-soft:#16332f;
 --grp:#ab93ee;--grp-soft:#242036;--nas:#6ea7f5;--nas-soft:#16243a;
 --ok:#5fcc98;--warn:#f0b64d;--bad:#ff8497;--bad-ink:#2b0a11;--gone:#7f8f8b;
 --ok-soft:#13302a;--warn-soft:#342914;--bad-soft:#3a1820;--gone-soft:#1d2624;
 --c-acc:#3aa679;--c-rej:#e0607a;
 --pop:0 16px 40px -10px rgba(0,0,0,.7),0 2px 6px rgba(0,0,0,.4);color-scheme:dark}
*{box-sizing:border-box}
html,body{margin:0}
body{background:var(--bg);color:var(--ink);font:14.5px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.muted{color:var(--muted)}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
button,input,select,textarea{font:inherit;color:inherit}
[hidden]{display:none!important}

/* ── Header ── */
.top{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:20px;flex-wrap:wrap;padding:10px clamp(14px,3vw,32px);background:color-mix(in srgb,var(--surface) 92%,transparent);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:11px;min-width:0}
.logo{width:34px;height:34px;border-radius:10px;background:var(--accent);color:var(--accent-ink);display:grid;place-items:center;flex:none}
.brand h1{font-size:16px;margin:0;line-height:1.2;font-weight:650}
.brand small{display:block;color:var(--muted);font-size:12px;overflow-wrap:anywhere}
.tabs{display:flex;gap:2px;flex-wrap:wrap;flex:1}
.tabs button{border:0;background:none;padding:7px 12px;border-radius:var(--r-s);color:var(--ink-2);cursor:pointer;font-weight:500;font-size:14px;display:flex;align-items:center;gap:7px}
.tabs button:hover{background:var(--surface-2)}
.tabs button[aria-current="page"]{background:var(--accent-soft);color:var(--accent)}
.tabs .n{font-size:11.5px;background:var(--sunken);color:var(--muted);border-radius:99px;padding:0 7px;font-weight:600}
.tabs button[aria-current="page"] .n{background:var(--accent);color:var(--accent-ink)}
.tools{display:flex;gap:6px;align-items:center}
.icon{width:34px;height:34px;display:grid;place-items:center;border:1px solid var(--line);border-radius:var(--r-s);background:var(--surface);cursor:pointer;color:var(--ink-2)}
.icon:hover{border-color:var(--accent);color:var(--accent)}
.icon{position:relative}
.icon.need{color:var(--warn);border-color:var(--warn)}
.icon.need::after{content:"";position:absolute;top:-4px;right:-4px;width:10px;height:10px;border-radius:50%;background:var(--warn);border:2px solid var(--surface)}
.frst{display:flex;align-items:center;gap:9px;margin:12px 0 4px;padding:10px 12px;border:1px solid var(--line);border-radius:var(--r-s);background:var(--surface-2)}
.frst .dot{width:10px;height:10px;border-radius:50%;background:var(--gone);flex:none}
.frst .dot.ok{background:var(--ok)}.frst .dot.bad{background:var(--bad)}
.frout{max-height:220px;overflow:auto;white-space:pre-wrap;background:var(--sunken);border:1px solid var(--line);border-radius:var(--r-s);padding:9px 11px;margin:6px 0 0}
main{padding:22px clamp(14px,3vw,32px) 56px;max-width:1520px;margin:0 auto}

/* ── Buttons and fields ── */
.btn{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);background:var(--surface);padding:7px 13px;border-radius:var(--r-s);cursor:pointer;font-weight:500;font-size:14px;white-space:nowrap;color:var(--ink)}
.btn:hover{border-color:var(--accent)}
.btn.pri{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}
.btn.pri:hover{filter:brightness(1.08)}
.btn.bad{color:var(--bad)}.btn.bad:hover{border-color:var(--bad)}
.btn.bad.solid{background:var(--bad);color:var(--bad-ink);border-color:var(--bad)}
.btn.sm{padding:4px 9px;font-size:13px}
.btn.ghost{border-color:transparent;background:none}
.btn:disabled{opacity:.5;cursor:not-allowed}
input,select,textarea{width:100%;padding:7px 10px;border:1px solid var(--line);border-radius:var(--r-s);background:var(--surface-2);min-width:0}
input:focus,select:focus,textarea:focus{border-color:var(--accent);outline:none;box-shadow:0 0 0 3px var(--accent-soft)}
label{display:block;font-size:12.5px;font-weight:550;color:var(--ink-2);margin:0 0 4px}
.hint{font-size:12.5px;color:var(--muted);margin:5px 0 0}
.err{color:var(--bad);font-size:13px;min-height:1px;margin:10px 0 0}
.err:empty{display:none}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:var(--r-s);overflow:hidden;background:var(--surface-2)}
.seg button{border:0;background:none;padding:6px 12px;cursor:pointer;font-size:13.5px;color:var(--ink-2)}
.seg button+button{border-left:1px solid var(--line)}
.seg button[aria-pressed="true"]{background:var(--accent);color:var(--accent-ink)}
.seg.status button[data-v="1"][aria-pressed="true"]{background:var(--bad);color:var(--bad-ink)}

/* ── Panels ── */
.split{display:grid;gap:18px;grid-template-columns:minmax(0,1fr)}
@media(min-width:1000px){.split{grid-template-columns:minmax(290px,370px) minmax(0,1fr);align-items:start}.split>.side{position:sticky;top:76px}}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:var(--r-l);padding:16px}
.panel>h2,.ph{font-size:15px;margin:0 0 12px;font-weight:650;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.ph .sp{flex:1}
.empty{color:var(--muted);text-align:center;padding:28px 10px;font-size:14px}
.note{border:1px solid var(--line);border-left:3px solid var(--accent);background:var(--surface-2);border-radius:var(--r-s);padding:9px 12px;font-size:13px;color:var(--ink-2);margin:0 0 14px}
.note.warn{border-left-color:var(--warn)}
.note.bad{border-left-color:var(--bad)}

/* ── List ── */
.search{position:relative;margin-bottom:10px}
.search svg{position:absolute;left:10px;top:50%;transform:translateY(-50%);color:var(--muted)}
.search input{padding-left:32px}
.filters{display:flex;gap:4px;flex-wrap:wrap;margin-bottom:10px}
.filters button{border:1px solid var(--line);background:var(--surface);border-radius:99px;padding:2px 10px;font-size:12.5px;cursor:pointer;color:var(--ink-2)}
.filters button[aria-pressed="true"]{background:var(--ink);color:var(--surface);border-color:var(--ink)}
.list{max-height:calc(100vh - 290px);overflow:auto;margin:0 -6px;padding:0 6px}
.row{display:flex;width:100%;align-items:center;gap:10px;text-align:left;padding:8px 10px;margin:1px 0;border:1px solid transparent;border-radius:var(--r-m);background:none;cursor:pointer;color:var(--ink)}
.row:hover{background:var(--surface-2)}
.row.sel{border-color:var(--accent);background:var(--accent-soft)}
.row .av{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;font-size:12px;font-weight:650;flex:none;background:var(--accent-soft);color:var(--accent);position:relative}
.row .av.g{background:var(--grp-soft);color:var(--grp);border-radius:8px}
.row .av.off{background:var(--gone-soft);color:var(--gone)}
.row .av i{position:absolute;right:-1px;bottom:-1px;width:10px;height:10px;border-radius:50%;background:var(--ok);border:2px solid var(--surface)}
.row .main{flex:1;min-width:0}
.row .nm,.row .sub{display:block}
.row .nm{font-weight:600;overflow-wrap:anywhere;line-height:1.3}
.row .sub{font-size:12px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row.off .nm{color:var(--muted);text-decoration:line-through;text-decoration-color:var(--bad)}
.count{font-size:12px;color:var(--muted);margin-top:8px;text-align:right}

/* ── Badges ── */
.badge{display:inline-flex;align-items:center;gap:4px;font-size:11.5px;font-weight:550;padding:1px 8px;border-radius:99px;background:var(--sunken);color:var(--ink-2);white-space:nowrap;line-height:1.6}
.badge.ok{background:var(--ok-soft);color:var(--ok)}
.badge.bad{background:var(--bad-soft);color:var(--bad)}
.badge.warn{background:var(--warn-soft);color:var(--warn)}
.badge.grp{background:var(--grp-soft);color:var(--grp)}
.badge.nas{background:var(--nas-soft);color:var(--nas)}
.badge.acc{background:var(--accent-soft);color:var(--accent)}

/* ── Overview ── */
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:12px;margin-bottom:18px}
.stat{background:var(--surface);border:1px solid var(--line);border-radius:var(--r-l);padding:14px 16px;cursor:pointer;text-align:left;color:var(--ink)}
.stat:hover{border-color:var(--accent)}
.stat b{display:block;font-size:28px;font-weight:650;line-height:1.15;letter-spacing:-.01em}
.stat span{font-size:12.5px;color:var(--muted)}
.stat.ok b{color:var(--ok)}.stat.bad b{color:var(--bad)}
.grid2{display:grid;gap:18px;grid-template-columns:minmax(0,1fr)}
@media(min-width:1000px){.grid2{grid-template-columns:minmax(0,1.4fr) minmax(0,1fr)}}
.meter{height:8px;border-radius:99px;background:var(--bad-soft);overflow:hidden;margin:6px 0 4px}
.meter i{display:block;height:100%;background:var(--ok)}

/* ── Tables ── */
.sc{overflow-x:auto}
table.t{width:100%;border-collapse:collapse;font-size:13.5px}
.t th,.t td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line-2);vertical-align:middle}
.t th{font-size:12px;color:var(--muted);font-weight:550;white-space:nowrap;background:var(--surface-2)}
.t th:first-child{border-top-left-radius:var(--r-s)}.t th:last-child{border-top-right-radius:var(--r-s)}
.t tr:last-child td{border-bottom:0}
.t td.num{text-align:right;white-space:nowrap}
.t a,.link{color:var(--accent);cursor:pointer;text-decoration:none;background:none;border:0;padding:0;font:inherit}
.t a:hover,.link:hover{text-decoration:underline}

/* ── Editor ── */
.ed-head{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:4px}
.ed-head h2{margin:0;font-size:19px;font-weight:650;overflow-wrap:anywhere}
.ed-head .sp{flex:1}
.fgrid{display:grid;gap:12px;grid-template-columns:minmax(0,1fr)}
@media(min-width:720px){.fgrid{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}}
.fgrid .full{grid-column:1/-1}
.pwline{display:flex;gap:6px}
.pwline select{flex:0 0 190px}
.sec{border-top:1px solid var(--line-2);padding-top:14px;margin-top:16px}
.sec>h3{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin:0 0 10px;font-weight:650;display:flex;align-items:center;gap:8px}
.sec>h3 .sp{flex:1}
.sec>h3 .btn{text-transform:none;letter-spacing:0}
.attrs .ar{display:grid;grid-template-columns:minmax(0,1.25fr) 78px minmax(0,1.6fr) 32px;gap:6px;margin-bottom:6px}
.attrs .hd{font-size:11.5px;color:var(--muted);font-weight:550}
.attrs .ar input,.attrs .ar select{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;padding:6px 8px}
.x{width:32px;height:32px;border:1px solid transparent;background:none;border-radius:var(--r-s);cursor:pointer;color:var(--muted);display:grid;place-items:center}
.x:hover{color:var(--bad);border-color:var(--bad-soft);background:var(--bad-soft)}
.inherit{font-size:12.5px;color:var(--muted);margin-top:8px}
.inherit .mono{color:var(--ink-2)}
.chips{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.chip{display:inline-flex;align-items:center;gap:6px;padding:3px 3px 3px 10px;border:1px solid var(--line);border-radius:99px;background:var(--surface-2);font-size:13px}
.chip.g{border-color:color-mix(in srgb,var(--grp) 40%,var(--line));background:var(--grp-soft)}
.chip .pr{width:46px;padding:1px 4px;font-size:12px;text-align:center;border-radius:99px}
.chip .x{width:22px;height:22px;border-radius:50%}
.addchip{display:flex;gap:6px;margin-top:8px;max-width:420px}
.presets{display:flex;flex-wrap:wrap;gap:6px}
.presets .btn{font-size:12.5px;padding:4px 10px;border-style:dashed}
.acts{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:18px;padding-top:14px;border-top:1px solid var(--line-2)}
.acts .sp{flex:1}
.dirty{font-size:12.5px;color:var(--warn)}
.secret{display:inline-flex;gap:6px;align-items:center}

/* ── Dialogs ── */
dialog{border:1px solid var(--line);border-radius:var(--r-l);padding:22px;width:min(520px,calc(100vw - 24px));max-height:92vh;background:var(--surface);color:var(--ink);box-shadow:var(--pop)}
dialog::backdrop{background:rgba(8,18,16,.5);backdrop-filter:blur(2px)}
dialog h2{margin:0 0 6px;font-size:17px}
dialog .fld{margin-top:12px}
dialog .dacts{display:flex;justify-content:flex-end;gap:8px;margin-top:20px}
#toast{position:fixed;left:50%;bottom:22px;transform:translateX(-50%) translateY(20px);background:var(--ink);color:var(--surface);padding:10px 16px;border-radius:var(--r-m);font-size:14px;opacity:0;pointer-events:none;transition:.2s;z-index:50;box-shadow:var(--pop);max-width:calc(100vw - 30px)}
#toast.on{opacity:1;transform:translateX(-50%)}
#toast.bad{background:var(--bad);color:var(--bad-ink)}

/* ── Theme menu ── */
.menuwrap{position:relative}
.menu{position:absolute;right:0;top:calc(100% + 6px);min-width:190px;background:var(--surface);border:1px solid var(--line);border-radius:var(--r-m);box-shadow:var(--pop);padding:4px;z-index:40}
.menu button{display:flex;width:100%;align-items:center;gap:8px;border:0;background:none;padding:7px 10px;border-radius:var(--r-s);cursor:pointer;text-align:left;color:var(--ink);font-size:14px}
.menu button:hover,.menu button:focus-visible{background:var(--surface-2)}
.menu .ck{width:16px;font-weight:700;color:var(--accent)}

/* ── Filters, chart and paging ── */
.filterbar{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin:4px 0 14px}
.filterbar .sp{flex:1}
.fl{font-size:12.5px;font-weight:600;color:var(--ink-2)}
.stat b.sm{font-size:21px;padding:4px 0 3px}
div.stat{cursor:default}div.stat:hover{border-color:var(--line)}
.legend{display:flex;gap:12px;font-size:12.5px;color:var(--ink-2);font-weight:400}
.sw{display:inline-block;width:12px;height:12px;border-radius:3px;vertical-align:-2px;margin-right:5px}
.sw.acc{background:var(--c-acc)}
.sw.rej{background:repeating-linear-gradient(45deg,var(--c-rej) 0 3px,color-mix(in srgb,var(--c-rej) 45%,var(--surface)) 3px 4.5px)}
.chart{position:relative;min-height:240px}
.chart svg{display:block;overflow:visible}
.chart .grid{stroke:var(--line-2)}
.chart .axis{stroke:var(--line)}
.chart .yl,.chart .xl{font-size:11px;fill:var(--muted)}
.chart .yl{text-anchor:end}.chart .xl{text-anchor:middle}
.chart .acc{fill:var(--c-acc)}
.chart .rej{fill:url(#hatch)}
.chart .hl{fill:var(--ink);fill-opacity:.06}
.tip{position:absolute;pointer-events:none;background:var(--surface);border:1px solid var(--line);border-radius:var(--r-m);box-shadow:var(--pop);padding:8px 11px;font-size:12.5px;min-width:160px;z-index:5}
.tip .tt{color:var(--muted);margin-bottom:5px}
.tip .tr{display:flex;align-items:center;gap:8px;line-height:1.7}
.tip .tr b{font-size:14px;min-width:30px;text-align:right}
.tip .k{width:12px;height:3px;border-radius:2px}
.tip .k.acc{background:var(--c-acc)}.tip .k.rej{background:var(--c-rej)}
.toplist td{padding:6px 8px}
.toplist td:first-child{width:100%}
.stats.rng{grid-template-columns:repeat(auto-fill,minmax(132px,1fr))}
.mini{height:4px;border-radius:2px;background:var(--line-2);margin-top:4px;overflow:hidden}
.mini i{display:block;height:100%;border-radius:2px}
.mini.ok i{background:var(--c-acc)}.mini.bad i{background:var(--c-rej)}
.unk .link{color:var(--ink-2);text-decoration:underline dotted;text-underline-offset:3px}
.flag{display:inline-flex;align-items:center;gap:3px;margin-left:7px;font-size:11.5px;font-weight:550;padding:0 7px;border-radius:99px;border:1px dashed var(--warn);color:var(--warn);background:var(--warn-soft);cursor:pointer;line-height:1.7;vertical-align:1px}
.flag:hover{border-style:solid}
.pbar{display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
.pbar .sp{flex:1}
.pinfo{font-size:12.5px}
.inl{display:inline-flex;align-items:center;gap:6px;margin:0;font-weight:500;color:var(--muted)}
.inl select{width:auto;padding:4px 8px;font-size:13px}
.pbody{transition:opacity .15s}
.pager{display:flex;gap:4px;justify-content:center;flex-wrap:wrap;margin-top:12px}
.pg{min-width:32px;height:32px;padding:0 8px;border:1px solid var(--line);background:var(--surface);border-radius:var(--r-s);cursor:pointer;color:var(--ink-2);font-size:13px}
.pg:hover:not(:disabled){border-color:var(--accent)}
.pg[aria-current="page"]{background:var(--accent);color:var(--accent-ink);border-color:var(--accent);font-weight:600}
.pg:disabled{opacity:.4;cursor:default}
.pager .gap{padding:0 2px;color:var(--muted);align-self:center}
.choices{display:grid;gap:8px;margin-top:14px}
.choice{display:flex;gap:10px;align-items:flex-start;padding:10px 12px;border:1px solid var(--line);border-radius:var(--r-m);cursor:pointer;margin:0;font-weight:400;color:var(--ink)}
.choice:has(input:checked){border-color:var(--accent);background:var(--accent-soft)}
.choice input{width:auto;margin-top:4px}
.choice b{display:block;font-size:14px}
.choice .hint{margin:2px 0 0;display:block}

/* ── Disconnect, default rule, database ── */
.backbtn{display:none}
.icon.live .ldot{width:9px;height:9px;border-radius:50%;background:var(--gone)}
.icon.live[aria-pressed="true"] .ldot{background:var(--ok);animation:pulse 2s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--ok) 55%,transparent)}70%{box-shadow:0 0 0 7px transparent}100%{box-shadow:0 0 0 0 transparent}}
#dbbtn[aria-pressed="true"]{border-color:var(--accent);color:var(--accent);background:var(--accent-soft)}
.row.pin{border:1px dashed color-mix(in srgb,var(--grp) 45%,var(--line));margin-bottom:10px}
.row.pin.sel{border-style:solid;border-color:var(--accent)}
.av.star{font-size:15px}
.dres{margin-top:14px;display:grid;gap:6px;max-height:42vh;overflow:auto}
.dline{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:7px 10px;border:1px solid var(--line-2);border-radius:var(--r-s);font-size:13px}
.spin{width:12px;height:12px;border-radius:50%;border:2px solid var(--line);border-top-color:var(--accent);animation:spin .8s linear infinite;flex:none}
@keyframes spin{to{transform:rotate(360deg)}}
.acts-cell{white-space:nowrap}
.acts-cell .btn+.btn{margin-left:4px}
pre.code{background:var(--sunken);border:1px solid var(--line);border-radius:var(--r-m);padding:12px;font:12px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;max-height:520px;overflow:auto;white-space:pre;margin:12px 0 0;color:var(--ink-2)}
label.check{display:flex;align-items:center;gap:8px;font-weight:400;color:var(--ink);margin:12px 0 0;font-size:14px;flex-wrap:wrap}
label.check input{width:auto;margin:0}
.bar2{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:14px}
.bar2 .sp{flex:1}
.grid2>*{min-width:0}
.optgrid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));margin-top:10px}
fieldset.optg{border:1px solid var(--line-2);border-radius:var(--r-m);padding:6px 12px 12px;margin:0;min-width:0;background:var(--surface-2)}
fieldset.optg legend{font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);font-weight:650;padding:0 6px}
.optl{display:block;font-size:12.5px;margin:8px 0 0}
.optl select,.optl input{margin-top:4px;background:var(--surface)}
label.check.opt{margin:9px 0 0;align-items:flex-start;font-size:13.5px;line-height:1.35;flex-wrap:nowrap}
label.check.opt input{margin-top:2px;flex:none}
label.check.opt .muted{font-size:12px;display:block}
label.check.opt.dis{opacity:.45}
details.gsec{border:1px solid var(--line-2);border-radius:var(--r-m);margin-top:8px;background:var(--surface)}
details.gsec>summary{cursor:pointer;padding:11px 14px;font-weight:600;font-size:14.5px;list-style:none;display:flex;align-items:center;gap:10px}
details.gsec>summary::-webkit-details-marker{display:none}
details.gsec>summary::before{content:"";width:7px;height:7px;border-right:2px solid var(--muted);border-bottom:2px solid var(--muted);transform:rotate(-45deg);transition:transform .15s;flex:none}
details.gsec[open]>summary::before{transform:rotate(45deg)}
details.gsec[open]>summary{border-bottom:1px solid var(--line-2)}
.gbody{padding:4px 14px 14px}
.gintro{margin:10px 0 0;font-size:13.5px;color:var(--ink-2)}
.glabel{font-size:13px;font-weight:600;color:var(--ink-2);overflow-wrap:anywhere}
.gnotes{margin:12px 0 0;padding-left:18px;font-size:13px;color:var(--ink-2)}
.gnotes li{margin:4px 0}
.dbgrid>div{grid-template-columns:minmax(0,1fr)}
.dbgrid .panel{min-width:0}
dl.kv{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:0 0 14px;font-size:13.5px}
dl.kv dt{color:var(--muted)}dl.kv dd{margin:0;overflow-wrap:anywhere}
.flow{display:grid;gap:5px;margin:2px 0 0;padding:0;list-style:none;counter-reset:f}
.flow li{counter-increment:f;display:flex;gap:9px;align-items:center;font-size:13px;color:var(--ink-2)}
.flow li::before{content:counter(f);width:20px;height:20px;border-radius:50%;background:var(--sunken);display:grid;place-items:center;font-size:11.5px;font-weight:650;flex:none}
.flow li.me{font-weight:600;color:var(--ink)}
.flow li.me::before{background:var(--accent);color:var(--accent-ink)}
#view>*{animation:fadein .16s ease-out}
@keyframes fadein{from{opacity:0;transform:translateY(3px)}to{opacity:1;transform:none}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}

/* ── Tablet and mobile ── */
#logout .lo{display:none}
@media(max-width:999px){.split.detail>.side{display:none}.split:not(.detail)>section{display:none}.backbtn{display:inline-flex}}
@media(max-width:760px){
 .top{gap:8px 10px;padding:8px 12px calc(6px);padding-top:max(8px,env(safe-area-inset-top))}
 .brand small{display:none}
 .brand h1{font-size:15px}
 .logo{width:30px;height:30px;border-radius:9px}
 .tools{margin-left:auto;gap:4px}
 .icon{width:34px;height:34px}
 #logout{width:34px;height:34px;min-height:34px;padding:0;justify-content:center}
 #logout .lt{display:none}#logout .lo{display:block}
 .tabs{order:3;flex:1 0 100%;flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none;margin:0 -12px;padding:2px 12px 2px;-webkit-overflow-scrolling:touch;scroll-snap-type:x proximity}
 .tabs::-webkit-scrollbar{display:none}
 .tabs button{flex:none;scroll-snap-align:start;padding:7px 11px}
 main{padding:12px 12px calc(28px + env(safe-area-inset-bottom))}
 .split>.side{position:static}
 .stats,.stats.rng{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-bottom:12px}
 .stat{padding:11px 12px}.stat b{font-size:23px}.stat b.sm{font-size:18px}
 .panel{padding:13px;border-radius:12px}
 .grid2{gap:12px}
 .filterbar{gap:8px}
 .seg{max-width:100%;overflow-x:auto;scrollbar-width:none}
 .seg button{flex:none;white-space:nowrap}
 .ph .seg{order:5;flex:1 0 100%}
 .list{max-height:none}
 .ed-head h2{font-size:17px}
 .pwline{flex-wrap:wrap}.pwline select{flex:1 0 100%}
 .pwline input{flex:1}
 form.panel .acts{position:sticky;bottom:0;z-index:4;background:var(--surface);margin:16px -13px -13px;padding:10px 13px calc(10px + env(safe-area-inset-bottom));border-radius:0 0 12px 12px;box-shadow:0 -8px 14px -10px rgba(0,0,0,.35)}
 .attrs .ar{grid-template-columns:minmax(0,1fr) 74px 32px;padding-bottom:8px;margin-bottom:8px;border-bottom:1px dashed var(--line-2)}
 .attrs .ar>input:last-of-type{grid-column:1/3}
 .attrs .ar>.x{grid-column:3;grid-row:1/3;align-self:center}
 .attrs .ar.hd{display:none}
 .presets .btn{flex:1 1 auto;justify-content:center}
 .addchip{max-width:none}
 dialog{width:100vw;max-width:100vw;margin:auto 0 0;border-radius:18px 18px 0 0;max-height:90vh;padding:18px 16px calc(16px + env(safe-area-inset-bottom));border-bottom:0}
 dialog .dacts{position:sticky;bottom:-16px;background:var(--surface);padding:10px 0 2px;margin-bottom:0}
 dialog .dacts .btn{flex:1;justify-content:center}
 .chart{min-height:200px}
 .legend{order:4;flex:1 0 100%}
 #toast{bottom:calc(16px + env(safe-area-inset-bottom))}
 .pbar{gap:8px 12px}
 .pinfo{flex-basis:100%;order:3}
 .pager{gap:3px}
}
@media(max-width:720px){
 table.t[data-lab] thead{display:none}
 table.t[data-lab],table.t[data-lab] tbody{display:block}
 table.t[data-lab] tr{display:block;border:1px solid var(--line-2);border-radius:var(--r-m);padding:8px 12px;margin-bottom:8px;background:var(--surface)}
 table.t[data-lab] tr:last-child td{border:0}
 table.t[data-lab] td{display:block;border:0;padding:3px 0;text-align:right;overflow:hidden;white-space:normal}
 table.t[data-lab] td::before{content:attr(data-label);float:left;color:var(--muted);font-size:12px;font-family:system-ui,sans-serif;padding-right:12px;line-height:1.9}
 table.t[data-lab] td:not([data-label])::before{content:none}
 table.t[data-lab] td.acts-cell{text-align:left;padding-top:8px;display:flex;gap:6px;flex-wrap:wrap}
 table.t[data-lab] td.acts-cell .btn{flex:1;justify-content:center;margin:0}
 table.t[data-lab] td.acts-cell:empty{display:none}
 .sc{overflow:visible}
}
@media(pointer:coarse){
 .btn{min-height:40px}.btn.sm{min-height:36px}
 .row{padding:11px 10px}
 .pg{min-width:40px;height:40px}
 input,select,textarea{min-height:42px;font-size:16px}
 .chip .pr{min-height:28px;font-size:14px}
 .x{width:38px;height:38px}
 .filters button{padding:5px 12px;font-size:13.5px}
}

/* ── Login ── */
.login{min-height:100vh;display:grid;place-items:center;padding:20px}
.login form{width:min(360px,100%);background:var(--surface);border:1px solid var(--line);border-radius:var(--r-l);padding:26px;box-shadow:var(--pop)}
.login .logo{margin-bottom:14px}
.login h1{font-size:19px;margin:0 0 4px}
.login .fld{margin-top:12px}
.login .btn{width:100%;justify-content:center;margin-top:18px;padding:9px}
</style></head>
<body>
<section class="login" id="login" hidden>
 <form id="loginForm" autocomplete="on">
  <div class="logo"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1"/></svg></div>
  <h1>RADIUS-panel</h1><p class="muted" style="margin:0">Logga in för att fortsätta.</p>
  <div class="fld"><label for="lu">Användarnamn</label><input id="lu" autocomplete="username" required></div>
  <div class="fld"><label for="lp">Lösenord</label><input id="lp" type="password" autocomplete="current-password" required></div>
  <p class="err" id="lerr"></p>
  <button class="btn pri">Logga in</button>
 </form>
</section>

<div id="app" hidden>
<header class="top">
 <div class="brand">
  <div class="logo"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1"/></svg></div>
  <div><h1>RADIUS-panel</h1><small id="dbinfo">–</small></div>
 </div>
 <nav class="tabs" id="tabs" aria-label="Sektioner">
  <button data-tab="overview">Översikt</button>
  <button data-tab="users">Användare <span class="n" id="nUsers">–</span></button>
  <button data-tab="groups">Grupper <span class="n" id="nGroups">–</span></button>
  <button data-tab="nas">NAS-klienter</button>
  <button data-tab="sessions">Sessioner <span class="n" id="nOnline">–</span></button>
  <button data-tab="auth">Autentiseringar</button>
  <button data-tab="audit">Granskningslogg</button>
 </nav>
 <div class="tools">
  <button class="icon live" id="live" aria-pressed="false" aria-label="Live-uppdatering"><span class="ldot"></span></button>
  <button class="icon" id="dbbtn" title="Databas och SQL-schema" aria-label="Databas" aria-pressed="false"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></svg></button>
  <button class="icon" id="reload" title="Uppdatera" aria-label="Uppdatera"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36L21 8"/><path d="M21 3v5h-5"/></svg></button>
  <button class="icon" id="frbtn" hidden title="Starta om FreeRADIUS" aria-label="Starta om FreeRADIUS"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v8"/><path d="M6.3 6.3a8 8 0 1 0 11.4 0"/></svg></button>
  <div class="menuwrap"><button class="icon" id="theme" title="Tema" aria-label="Tema" aria-haspopup="menu" aria-expanded="false"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 3v18a9 9 0 0 0 0-18z" fill="currentColor"/></svg></button>
   <div class="menu" id="themeMenu" role="menu" hidden>
    <button role="menuitemradio" data-theme="system"><span class="ck"></span>Följ systemet</button>
    <button role="menuitemradio" data-theme="light"><span class="ck"></span>Ljust</button>
    <button role="menuitemradio" data-theme="dark"><span class="ck"></span>Mörkt</button></div></div>
  <button class="btn sm lang" id="langbtn" data-notr title="Language / Språk" aria-label="Language / Språk"></button>
  <button class="btn sm" id="logout" hidden title="Logga ut" aria-label="Logga ut"><svg class="lo" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5M21 12H9"/></svg><span class="lt">Logga ut</span></button>
 </div>
</header>
<main id="view"></main>
</div>

<dialog id="dlg"></dialog>
<div id="toast" role="status" aria-live="polite"></div>
<datalist id="attrList"></datalist>
<datalist id="groupList"></datalist>
<datalist id="userList"></datalist>

<script>
"use strict";
const $=s=>document.querySelector(s), $$=(s,r=document)=>[...r.querySelectorAll(s)];
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const ICON_BACK=(to,label)=>`<button type="button" class="btn sm ghost backbtn" data-back="${to}">‹ ${label}</button>`;
const ICON={
 search:'<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
 x:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M6 6l12 12M18 6 6 18"/></svg>',
 plus:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
 eye:'<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',
 dice:'<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="4"/><circle cx="8.5" cy="8.5" r="1.2" fill="currentColor"/><circle cx="15.5" cy="15.5" r="1.2" fill="currentColor"/><circle cx="15.5" cy="8.5" r="1.2" fill="currentColor"/><circle cx="8.5" cy="15.5" r="1.2" fill="currentColor"/></svg>',
 flag:'<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5 21V4"/><path d="M5 4h11l-2 4 2 4H5"/></svg>',
 dl:'<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 3v12m0 0-4-4m4 4 4-4M4 19h16"/></svg>'
};
const ATTRS=["Cisco-AVPair","Class","Filter-Id","Framed-IP-Address","Framed-IP-Netmask","Framed-Pool","Framed-Protocol","Framed-Route",
 "Idle-Timeout","Reply-Message","Service-Type","Session-Timeout","Termination-Action","Acct-Interim-Interval",
 "Tunnel-Type","Tunnel-Medium-Type","Tunnel-Private-Group-Id","Tunnel-Password","Egress-VLANID","Egress-VLAN-Name",
 "Auth-Type","Calling-Station-Id","Called-Station-Id","NAS-IP-Address","NAS-Identifier","NAS-Port-Type","Simultaneous-Use","Expiration","Login-Time","Max-Daily-Session","Huntgroup-Name",
 "Cisco-Account-Info","Cisco-NAS-Port","Mikrotik-Rate-Limit","Mikrotik-Group","Mikrotik-Wireless-PSK","Aruba-MPSK-Passphrase","Aruba-User-Role","Ruckus-User-Groups","Fortinet-Group-Name","Juniper-Local-User-Name","PaloAlto-Admin-Role","WISPr-Bandwidth-Max-Up","WISPr-Bandwidth-Max-Down"];
const PW_HELP={"Cleartext-Password":"Fungerar med alla metoder (PAP, CHAP, MS-CHAPv2, PEAP, EAP-TTLS). Sparas läsbart i databasen.",
 "NT-Password":"Fungerar med PAP, MS-CHAPv2 och PEAP. Inte med CHAP.",
 "SSHA2-512-Password":"Saltad SHA-512. Fungerar bara med PAP (t.ex. EAP-TTLS/PAP eller enhetsinloggning), inte PEAP/MS-CHAPv2.",
 "SSHA2-256-Password":"Saltad SHA-256. Fungerar bara med PAP, inte PEAP/MS-CHAPv2.",
 "SSHA-Password":"Saltad SHA-1. Fungerar bara med PAP, inte PEAP/MS-CHAPv2."};
const PW_SHORT={"Cleartext-Password":"klartext","NT-Password":"NT-hash","SSHA2-512-Password":"SSHA-512","SSHA2-256-Password":"SSHA-256","SSHA-Password":"SSHA","Crypt-Password":"crypt","MD5-Password":"MD5"};
const MON=["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
const normMac=(m,sep="-")=>{const h=String(m).replace(/[^0-9a-f]/gi,"").toLowerCase();if(h.length!==12)return null;return h.match(/../g).join(sep)};
const IPSK_VENDORS={
 "Cisco (WLC/9800)":(k,f)=>[["Cisco-AVPair","+=","psk-mode="+f],["Cisco-AVPair","+=","psk="+k]],
 "Aruba":k=>[["Aruba-MPSK-Passphrase",":=",k]],
 "MikroTik":k=>[["Mikrotik-Wireless-PSK",":=",k]],
 "Generisk (Tunnel-Password)":k=>[["Tunnel-Password",":=",k]]};
const isPskRow=(a,v)=>a==="Cisco-AVPair"&&/^psk(-mode)?=/.test(v)||a==="Aruba-MPSK-Passphrase"||a==="Mikrotik-Wireless-PSK"||a==="Tunnel-Password";
function pskCheck(o){const hex=o.vend.startsWith("Cisco")&&o.f==="hex";
 if(hex)return /^[0-9a-fA-F]{64}$/.test(o.k)?null:"En hex-nyckel ska vara exakt 64 hexsiffror.";
 return /^[\x20-\x7e]{8,63}$/.test(o.k)?null:"Nyckeln ska vara 8–63 tecken (vanliga ASCII-tecken, inga å/ä/ö).";}
const PRESETS=[
 {label:"VLAN",ask:[{n:"v",l:"VLAN-ID",ph:"20",re:/^\d{1,4}$/,msg:"Ange ett VLAN-nummer (1–4094)."}],
  add:v=>({reply:[["Tunnel-Type",":=","VLAN"],["Tunnel-Medium-Type",":=","IEEE-802"],["Tunnel-Private-Group-Id",":=",v.v]]})},
 {label:"Cisco admin (priv 15)",add:()=>({reply:[["Service-Type",":=","NAS-Prompt-User"],["Cisco-AVPair","+=","shell:priv-lvl=15"]]})},
 {label:"Sessionstid",ask:[{n:"s",l:"Sekunder",ph:"28800",re:/^\d+$/,msg:"Ange antal sekunder.",help:"28800 = 8 timmar, 86400 = 1 dygn."}],add:v=>({reply:[["Session-Timeout",":=",v.s]]})},
 {label:"Inaktivitetstid",ask:[{n:"s",l:"Sekunder",ph:"900",re:/^\d+$/,msg:"Ange antal sekunder."}],add:v=>({reply:[["Idle-Timeout",":=",v.s]]})},
 {label:"Fast IP",ask:[{n:"ip",l:"IPv4-adress",ph:"10.0.20.15",re:/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/,msg:"Ange en giltig IPv4-adress."}],add:v=>({reply:[["Framed-IP-Address",":=",v.ip]]})},
 {label:"ACL (Filter-Id)",ask:[{n:"f",l:"Filternamn",ph:"GUEST-ACL.in"}],add:v=>({reply:[["Filter-Id",":=",v.f]]})},
 {label:"Max samtidiga",ask:[{n:"n",l:"Antal samtidiga sessioner",ph:"1",re:/^\d+$/,msg:"Ange ett heltal.",help:"Kräver att session-sektionen i FreeRADIUS använder sql."}],add:v=>({check:[["Simultaneous-Use",":=",v.n]]})},
 {label:"Utgångsdatum",ask:[{n:"d",l:"Konto upphör",type:"date",re:/^\d{4}-\d\d-\d\d$/,msg:"Välj ett datum."}],
  add:v=>{const[y,m,d]=v.d.split("-");return{check:[["Expiration",":=",`${MON[+m-1]} ${d} ${y} 00:00:00`]]}}},
 {label:"Lås till MAC",ask:[{n:"m",l:"MAC-adress",ph:"aa:bb:cc:dd:ee:ff",fn:normMac,msg:"Ange en MAC-adress med 12 hexsiffror."}],
  add:v=>({check:[["Calling-Station-Id","==",normMac(v.m).toUpperCase()]]})},
 {label:"iPSK",intro:"Ger klienten en egen wifi-nyckel. Används oftast med MAB, där användarnamnet är klientens MAC-adress. SSID:n behöver MAC-filtrering och AAA override.",
  ask:()=>[{n:"vend",l:"Tillverkare",options:Object.keys(IPSK_VENDORS),v:"Cisco (WLC/9800)"},
   {n:"k",l:"Nyckel (PSK)",v:genPw(16),help:"Wifi-lösenordet klienten ska använda. Det sparas läsbart i radreply eftersom WLC:n behöver det."},
   {n:"f",l:"Format",options:["ascii","hex"],v:"ascii",help:"Gäller bara Cisco. Hex kräver exakt 64 hexsiffror. Generisk (Tunnel-Password) fungerar med hostapd-baserade AP:er som OpenWrt och TP-Link Omada."}],
  check:pskCheck,add:v=>({remove:isPskRow,reply:IPSK_VENDORS[v.vend](v.k,v.f)})},
];

/* ── Language ── */
const LANG=document.documentElement.dataset.lang==="sv"?"sv":"en", LOCALE=LANG==="sv"?"sv-SE":"en-GB";
const TR={exact:{},pat:[]};
function trWord(s){if(s in TR.exact)return TR.exact[s];const c=s.charAt(0).toUpperCase()+s.slice(1);
 if(s&&s[0]!==c[0]&&c in TR.exact){const v=TR.exact[c];return v.charAt(0).toLowerCase()+v.slice(1)}return s}
function trText(s){let k=s.trim();if(!k||!/[A-Za-zÅÄÖåäö]/.test(k))return s;
 if(/\s\s|\n/.test(k)){const n=k.replace(/\s+/g," ");const v=trText(n);if(v===n)return s;const m=s.match(/^\s*/)[0],e=s.match(/\s*$/)[0];return m+v.trim()+e}
 if(k in TR.exact)return s.replace(k,TR.exact[k]);
 const w=trWord(k);if(w!==k)return s.replace(k,w);
 if(k.includes(" · "))return s.replace(k,k.split(" · ").map(trText).join(" · "));
 for(const [rx,rep] of TR.pat){const m=k.match(rx);if(m)return s.replace(k,rep.replace(/\$(\d)/g,(_,i)=>trWord(m[+i]||"")))}
 return s}
const TR_SKIP="PRE,CODE,TEXTAREA,SCRIPT,STYLE,.mono,[data-notr],[data-user],.link[data-unknown],[data-group],.uname", TR_ASKIP="[data-notr]";
function trAttrs(el){if(el.closest(TR_ASKIP))return;
 for(const a of ["placeholder","title","aria-label"]){const v=el.getAttribute(a);if(v){const t=trText(v);if(t!==v)el.setAttribute(a,t)}}}
function trNode(n){
 if(n.nodeType===3){const p=n.parentElement;if(!p||p.closest(TR_SKIP))return;const v=trText(n.nodeValue);if(v!==n.nodeValue)n.nodeValue=v;return}
 if(n.nodeType!==1)return;
 trAttrs(n);n.querySelectorAll("[placeholder],[title],[aria-label]").forEach(trAttrs);
 if(n.closest(TR_SKIP))return;
 const w=document.createTreeWalker(n,NodeFilter.SHOW_TEXT);let t;const list=[];while(t=w.nextNode())list.push(t);list.forEach(trNode)}
let TRON=false;
function startTranslator(dict){
 if(TRON)return;TRON=true;
 if(LANG!=="en"||!dict){document.documentElement.classList.add("trready");return}
 TR.exact=dict.exact||{};TR.pat=(dict.pat||[]).map(([p,r])=>[new RegExp(p),r]);
 trNode(document.body);document.title=trText(document.title);
 new MutationObserver(ms=>{for(const m of ms){
  if(m.type==="characterData")trNode(m.target);
  else if(m.type==="attributes")trNode(m.target.nodeType===1?m.target:m.target.parentElement);
  else m.addedNodes.forEach(trNode)}}).observe(document.body,{childList:true,subtree:true,characterData:true,attributes:true,attributeFilter:["placeholder","title","aria-label"]});
 document.documentElement.classList.add("trready")}

let CFG={}, S={tab:"overview",users:[],groups:[],nas:[],known:new Set(),ufilter:"all",uq:"",gq:"",dirty:false,orange:"24h",
 sactive:true,sq:"",areply:"",aq:"",
 pg:{sess:{page:1,size:25,hours:"7d"},auth:{page:1,size:50,hours:"7d"},usess:{page:1,size:10,hours:"30d"},uauth:{page:1,size:10,hours:"30d"}}};

/* ── Helpers ── */
async function api(path,body){
 const o=body===undefined?{headers:{"X-Lang":LANG}}:{method:"POST",headers:{"Content-Type":"application/json","X-Requested-With":"radpanel","X-Lang":LANG},body:JSON.stringify(body)};
 let r;try{r=await fetch(path,o)}catch(e){throw new Error("Kunde inte nå servern.")}
 const j=await r.json().catch(()=>({error:"Ogiltigt svar från servern."}));
 if(r.status===401&&path!=="/api/login"){showLogin();throw new Error(j.error||"Inloggning krävs.")}
 if(!r.ok)throw new Error(j.error||r.statusText);
 return j;
}
let tt;function toast(m,bad){const t=$("#toast");t.textContent=m;t.className="on"+(bad?" bad":"");clearTimeout(tt);tt=setTimeout(()=>t.className="",bad?5200:2800)}
const fmtDate=s=>s?String(s).replace("T"," ").slice(0,16):"–";
function ago(s){if(!s)return"aldrig";const d=new Date(String(s).replace(" ","T"));if(isNaN(d))return fmtDate(s);const m=Math.round((Date.now()-d)/60000);
 if(m<1)return"nyss";if(m<60)return m+" min sedan";const h=Math.round(m/60);if(h<24)return h+" h sedan";const dd=Math.round(h/24);return dd<45?dd+" d sedan":fmtDate(s).slice(0,10)}
function bytes(n){n=+n||0;if(n<1024)return n+" B";const u=["kB","MB","GB","TB"];let i=-1;do{n/=1024;i++}while(n>=1024&&i<3);return n.toFixed(n<10?1:0)+" "+u[i]}
function dur(s){s=+s||0;const h=Math.floor(s/3600),m=Math.floor(s%3600/60);return h?`${h} h ${m} min`:m?`${m} min`:`${s} s`}
function liveDur(st){if(!st)return"–";const d=new Date(String(st).replace(" ","T"));return isNaN(d)?"–":dur(Math.max(0,(Date.now()-d)/1000))}
const initials=n=>{const p=String(n).replace(/[^A-Za-zÅÄÖåäö0-9 ._-]/g,"").split(/[ ._@-]+/).filter(Boolean);return((p[0]||"?")[0]+(p[1]?p[1][0]:(p[0]||"")[1]||"")).toUpperCase()};
const resBadge=r=>r==="Access-Accept"?'<span class="badge ok">Godkänd</span>':r==="Access-Reject"?'<span class="badge bad">Nekad</span>':`<span class="badge">${esc(r)}</span>`;
function genPw(n=16){const a="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";const r=new Uint32Array(n);crypto.getRandomValues(r);return[...r].map(x=>a[x%a.length]).join("")}

/* ── Dialogs ── */
function modal(html,init){
 return new Promise(res=>{
  const d=$("#dlg");let done=false;const fin=v=>{if(done)return;done=true;d.close();res(v)};
  d.innerHTML=html;d.onclose=()=>{if(!d.open)fin(null)};
  $$("[data-cancel]",d).forEach(b=>b.onclick=()=>fin(null));
  init(d,fin);d.showModal();
  const f=d.querySelector("input,select,textarea");if(f)f.focus();
 });
}
function ask(title,fields,ok="Lägg till",intro="",check=null){
 return modal(`<form method="dialog"><h2>${esc(title)}</h2>${intro?`<p class="muted" style="margin:0">${intro}</p>`:""}
  ${fields.map((f,i)=>`<div class="fld"><label for="ak${i}">${esc(f.l)}</label>
   ${f.options?`<select id="ak${i}">${f.options.map(o=>`<option${o===f.v?" selected":""}>${esc(o)}</option>`).join("")}</select>`
   :`<input id="ak${i}" type="${f.type||"text"}" placeholder="${esc(f.ph||"")}" value="${esc(f.v||"")}" autocomplete="off" ${f.list?`list="${f.list}"`:""}>`}
   ${f.help?`<p class="hint">${esc(f.help)}</p>`:""}</div>`).join("")}
  <p class="err" id="akerr"></p><div class="dacts"><button type="button" class="btn" data-cancel>Avbryt</button><button class="btn pri">${esc(ok)}</button></div></form>`,
 (d,fin)=>{d.querySelector("form").onsubmit=e=>{e.preventDefault();const out={};
  for(const[i,f]of fields.entries()){const v=$("#ak"+i).value.trim();
   if(f.re&&!f.re.test(v)||f.fn&&!f.fn(v)||!f.optional&&!v){$("#akerr").textContent=f.msg||`Fyll i ${f.l.toLowerCase()}.`;$("#ak"+i).focus();return}
   out[f.n]=v}
  const ce=check&&check(out);if(ce){$("#akerr").textContent=ce;return}
  fin(out)}});
}
function confirmBox(title,text,{ok="Ta bort",typed=null}={}){
 return modal(`<form method="dialog"><h2>${esc(title)}</h2><p style="margin:6px 0 0">${text}</p>
  ${typed?`<div class="fld"><label for="cfin">Skriv <span class="mono">${esc(typed)}</span> för att bekräfta</label><input id="cfin" autocomplete="off"></div>`:""}
  <div class="dacts"><button type="button" class="btn" data-cancel>Avbryt</button><button class="btn bad solid" id="cfok" ${typed?"disabled":""}>${esc(ok)}</button></div></form>`,
 (d,fin)=>{if(typed)$("#cfin").oninput=e=>$("#cfok").disabled=e.target.value!==typed;
  d.querySelector("form").onsubmit=e=>{e.preventDefault();fin(true)}});
}

/* ── Login (script) ── */
function showLogin(){$("#app").hidden=true;$("#login").hidden=false;$("#lu").value=$("#lu").value||"";$("#lu").focus()}
$("#loginForm").onsubmit=async e=>{e.preventDefault();$("#lerr").textContent="";
 try{await api("/api/login",{user:$("#lu").value,password:$("#lp").value});$("#lp").value="";await boot()}
 catch(x){$("#lerr").textContent=x.message}};
$("#logout").onclick=async()=>{await api("/api/logout",{}).catch(()=>{});showLogin()};

/* ── Navigation ── */
function go(tab,sel){const h="#/"+tab+(sel!=null?"/"+encodeURIComponent(sel):"");if(location.hash===h)route();else location.hash=h}
async function guard(){if(!S.dirty)return true;const ok=await confirmBox("Osparade ändringar","Du har ändringar som inte är sparade. Vill du lämna dem?",{ok:"Lämna utan att spara"});if(ok)S.dirty=false;return!!ok}
let lastHash="";
window.addEventListener("hashchange",async()=>{if(S.dirty&&!(await guard())){history.replaceState(null,"",lastHash);return}route()});
function route(){
 lastHash=location.hash;
 const[,tab="overview",sel]=location.hash.split("/");
 S.tab=["overview","users","groups","catchall","nas","sessions","auth","audit","database"].includes(tab)?tab:"overview";
 S.sel=sel!=null?decodeURIComponent(sel):null;
 const cur=S.tab==="catchall"?"groups":S.tab;
 $$("#tabs button").forEach(b=>b.setAttribute("aria-current",b.dataset.tab===cur?"page":"false"));
 $("#dbbtn").setAttribute("aria-pressed",S.tab==="database");
 const ab=$("#tabs [aria-current=page]");if(ab&&ab.scrollIntoView)ab.scrollIntoView({inline:"nearest",block:"nearest"});
 S.liveHook=null;
 ({overview:vOverview,users:vUsers,groups:vGroups,catchall:vGroups,nas:vNas,sessions:vSessions,auth:vAuth,audit:vAudit,database:vDatabase})[S.tab]();
}
$("#tabs").onclick=e=>{const b=e.target.closest("button");if(b)go(b.dataset.tab)};
$("#live").onclick=()=>{setLive(!S.live);if(S.live)liveTick()};
$("#dbbtn").onclick=()=>go("database");
$("#reload").onclick=async()=>{if(await guard()){await refreshLists();route()}};
function themePref(){try{const t=localStorage.getItem("rp-theme");return t==="light"||t==="dark"?t:"system"}catch(e){return"system"}}
function paintThemeMenu(){const t=themePref();$$("#themeMenu button").forEach(b=>{const on=b.dataset.theme===t;b.setAttribute("aria-checked",on);b.querySelector(".ck").textContent=on?"✓":""});
 $("#theme").title="Tema: "+({system:"följ systemet",light:"ljust",dark:"mörkt"})[t]}
function setTheme(t){const r=document.documentElement;if(t==="system")delete r.dataset.theme;else r.dataset.theme=t;try{localStorage.setItem("rp-theme",t)}catch(e){}paintThemeMenu()}
function themeMenu(open){$("#themeMenu").hidden=!open;$("#theme").setAttribute("aria-expanded",open);if(open){paintThemeMenu();$("#themeMenu [aria-checked=true]").focus()}}
$("#theme").onclick=e=>{e.stopPropagation();themeMenu($("#themeMenu").hidden)};
$("#themeMenu").onclick=e=>{const b=e.target.closest("[data-theme]");if(b){setTheme(b.dataset.theme);themeMenu(false);$("#theme").focus()}};
document.addEventListener("click",e=>{if(!e.target.closest(".menuwrap"))themeMenu(false)});
document.addEventListener("keydown",e=>{if(e.key==="Escape"&&!$("#themeMenu").hidden){themeMenu(false);$("#theme").focus()}});
document.addEventListener("click",e=>{const bk=e.target.closest("[data-back]");if(bk){e.preventDefault();go(bk.dataset.back);return}});
document.addEventListener("click",e=>{if(!e.target.closest("#app"))return;
 const u=e.target.closest("[data-user]");if(u){e.preventDefault();openUser(u.dataset.user);return}
 const k=e.target.closest("[data-unknown]");if(k){e.preventDefault();addUnknown(k.dataset.unknown)}});
window.addEventListener("beforeunload",e=>{if(S.dirty){e.preventDefault();e.returnValue=""}});

async function refreshLists(){
 const[u,g,c]=await Promise.all([api("/api/users"),api("/api/groups"),api("/api/catchall").catch(()=>null)]);S.catch=c;
 S.users=u;S.groups=g;S.known=new Set(u.map(x=>x.name));
 $("#nUsers").textContent=u.length;$("#nGroups").textContent=g.length;
 const on=u.reduce((a,x)=>a+(x.online||0),0);$("#nOnline").textContent=on;
 $("#groupList").innerHTML=g.map(x=>`<option value="${esc(x.name)}">`).join("");
 $("#userList").innerHTML=u.slice(0,2000).map(x=>`<option value="${esc(x.name)}">`).join("");
}
const view=html=>{$("#view").onclick=null;$("#view").innerHTML=html};
const errView=e=>view(`<div class="panel"><div class="note bad" style="margin:0"><b>Kunde inte hämta data.</b><br>${esc(e.message)}</div></div>`);

/* ── Overview ── */
const RANGES=[["1h","1 timme"],["24h","24 timmar"],["7d","7 dagar"],["30d","30 dagar"],["90d","90 dagar"],["365d","1 år"]];
const nf=new Intl.NumberFormat(LOCALE);
function niceMax(v){const raw=v/4,p=10**Math.floor(Math.log10(raw||1)),n=raw/p,s=(n<=1?1:n<=2?2:n<=5?5:10)*p;return Math.max(4,Math.ceil(s)*4)}
const pad2=n=>String(n).padStart(2,"0");
const hm=d=>pad2(d.getHours())+":"+pad2(d.getMinutes());
const dm=d=>d.toLocaleDateString(LOCALE,{day:"numeric",month:"short"});
function bucketLabel(t,bk,long){const d=new Date(t),e=new Date(t+bk*1000);
 if(bk<86400)return long?`${dm(d)} ${hm(d)}–${hm(e)}`:(bk>=21600?d.toLocaleDateString(LOCALE,{weekday:"short"})+" "+hm(d):hm(d));
 if(bk===86400)return long?d.toLocaleDateString(LOCALE,{weekday:"short",day:"numeric",month:"short",year:"numeric"}):dm(d);
 return long?`Veckan från ${dm(d)} ${d.getFullYear()}`:dm(d)}
function userCell(n){return S.known.has(n)?`<a data-user="${esc(n)}">${esc(n)}</a>`
 :`<span class="unk"><button class="link" data-unknown="${esc(n)}" title="Okänd användare – klicka för att lägga till">${esc(n)}</button><button class="flag" data-unknown="${esc(n)}" title="Lägg till som användare">${ICON.flag} Lägg till</button></span>`}

async function vOverview(){
 if(!$("#ovroot")){
  view(`<div id="ovroot"><div id="ovglobal"></div>
   <div class="filterbar"><span class="fl">Tidsintervall</span><div class="seg" id="orange">${RANGES.map(([k,l])=>`<button data-r="${k}" aria-pressed="${S.orange===k}">${l}</button>`).join("")}</div>
   <span class="sp"></span><span class="muted" id="ovts" style="font-size:12.5px"></span></div><div id="ov"><p class="muted">Hämtar…</p></div></div>`);
  $("#orange").onclick=e=>{const b=e.target.closest("button");if(!b)return;S.orange=b.dataset.r;$$("#orange button").forEach(x=>x.setAttribute("aria-pressed",x===b));loadOverview()};
  $("#view").onclick=e=>{
   if(e.target.closest("#ctab")){const t=$("#ctable"),c=$("#chart");t.hidden=!t.hidden;c.hidden=!t.hidden;$("#ctab").textContent=t.hidden?"Visa tabell":"Visa diagram";if(t.hidden)drawChart();return}
   const g=e.target.closest("[data-go]");if(!g)return;
   if(g.dataset.f)S.ufilter=g.dataset.f;
   if(g.dataset.reply!=null){S.areply=g.dataset.reply;S.pg.auth.hours=S.orange==="1h"?"24h":S.orange;S.pg.auth.page=1}
   if(g.dataset.go==="sessions"&&g.dataset.all){S.sactive=false;S.pg.sess.hours=S.orange==="1h"?"24h":S.orange;S.pg.sess.page=1}
   go(g.dataset.go)};
 }
 S.liveHook=()=>loadOverview(true);
 loadOverview();
}
async function loadOverview(silent){
 const box=$("#ov");if(!box)return;if(!silent)box.style.opacity=.55;
 let o;try{o=await api("/api/overview?range="+S.orange)}catch(e){box.style.opacity=1;box.innerHTML=`<div class="panel"><div class="note bad" style="margin:0">${esc(e.message)}</div></div>`;return}
 if(!$("#ov"))return;
 S.ov=o;box.style.opacity=1;
 const na=v=>v==null?"–":nf.format(v),a=o.auth,c=o.acct,lbl=RANGES.find(r=>r[0]===o.range)[1].toLowerCase();
 $("#ovts").textContent="Uppdaterad "+hm(new Date());
 $("#ovglobal").innerHTML=`<div class="stats">
  <button class="stat" data-go="users"><b>${na(o.users)}</b><span>Användare</span></button>
  <button class="stat ${o.disabled?"bad":""}" data-go="users" data-f="off"><b>${na(o.disabled)}</b><span>Spärrade konton</span></button>
  <button class="stat" data-go="groups"><b>${na(o.groups)}</b><span>Grupper</span></button>
  <button class="stat" data-go="nas"><b>${na(o.nas)}</b><span>NAS-klienter</span></button>
  <button class="stat ok" data-go="sessions"><b>${na(o.online)}</b><span>Aktiva sessioner nu</span></button></div>`;
 const tot=a?a.accept+a.reject:0,pct=tot?Math.round(a.accept/tot*100):null;
 box.innerHTML=`<div class="stats rng">
  <button class="stat ok" data-go="auth" data-reply="Access-Accept"><b>${a?na(a.accept):"–"}</b><span>Godkända</span></button>
  <button class="stat ${a&&a.reject?"bad":""}" data-go="auth" data-reply="Access-Reject"><b>${a?na(a.reject):"–"}</b><span>Nekade</span></button>
  <div class="stat"><b>${pct==null?"–":pct+" %"}</b><span>Andel godkända</span></div>
  <div class="stat"><b>${a?na(a.unique):"–"}</b><span>Unika användare inloggade</span></div>
  <button class="stat" data-go="sessions" data-all="1"><b>${c?na(c.sessions):"–"}</b><span>Sessioner startade</span></button>
  <div class="stat"><b>${c?na(c.devices):"–"}</b><span>Unika enheter (MAC)</span></div>
  <div class="stat"><b class="sm">${c?bytes(c.out):"–"}</b><span>Ner · upp ${c?bytes(c.in):"–"}</span></div>
  <div class="stat"><b class="sm">${c&&c.avg!=null?dur(Math.round(c.avg)):"–"}</b><span>Snittlängd per session</span></div></div>
 <div class="grid2">
  <div class="panel"><div class="ph">Autentiseringar, senaste ${esc(lbl)}<span class="sp"></span>
    <span class="legend"><span><i class="sw acc"></i>Godkända</span><span><i class="sw rej"></i>Nekade</span></span>
    <button class="btn sm" id="ctab">Visa tabell</button></div>
   ${a?`<div class="chart" id="chart"></div><div id="ctable" hidden>${chartTable(a.series,o.bucket)}</div>`:'<p class="empty">Tabellen radpostauth används inte (post-auth med sql är avstängt).</p>'}</div>
  <div style="display:grid;gap:18px;align-content:start">
   <div class="panel"><h2>Flest nekade</h2>${topList(a&&a.topReject,"bad","Inga nekade försök.")}</div>
   <div class="panel"><h2>Mest aktiva</h2>${topList(a&&a.topAccept,"ok","Inga godkända inloggningar.")}</div>
  </div></div>
 <div class="panel" style="margin-top:18px"><div class="ph">Senaste autentiseringarna<span class="sp"></span><button class="btn sm" data-go="auth">Visa alla</button></div>
  ${o.recent==null?'<p class="empty">radpostauth används inte.</p>':o.recent.length?`<div class="sc"><table class="t"><thead><tr><th>Tid</th><th>Användare</th><th>Resultat</th></tr></thead><tbody>
  ${o.recent.map(r=>`<tr><td class="mono">${esc(fmtDate(r.authdate))}</td><td>${userCell(r.username)}</td><td>${resBadge(r.reply)}</td></tr>`).join("")}</tbody></table></div>`:'<p class="empty">Inga autentiseringar loggade än.</p>'}</div>`;
 drawChart();
}
function topList(l,cls,empty){
 if(!l||!l.length)return `<p class="muted" style="margin:0">${empty}</p>`;
 const mx=Math.max(...l.map(r=>r.n));
 return `<table class="t toplist"><tbody>${l.map(r=>`<tr><td>${userCell(r.username)}<div class="mini ${cls}"><i style="width:${Math.max(2,r.n/mx*100)}%"></i></div></td><td class="num"><b>${nf.format(r.n)}</b></td></tr>`).join("")}</tbody></table>`;
}
function chartTable(ser,bk){
 const rows=ser.filter(s=>s.accept||s.reject);
 return rows.length?`<div class="sc" style="max-height:320px"><table class="t"><thead><tr><th>Period</th><th class="num">Godkända</th><th class="num">Nekade</th></tr></thead><tbody>
  ${rows.map(s=>`<tr><td>${esc(bucketLabel(s.t,bk,true))}</td><td class="num">${nf.format(s.accept)}</td><td class="num">${nf.format(s.reject)}</td></tr>`).join("")}</tbody></table></div>
  <p class="hint">Perioder utan försök visas inte.</p>`:'<p class="empty">Inga försök i perioden.</p>';
}
function barPath(x,y,w,h,r){r=Math.min(r,w/2,h);return `M${x},${y+h}V${y+r}Q${x},${y} ${x+r},${y}H${x+w-r}Q${x+w},${y} ${x+w},${y+r}V${y+h}Z`}
function drawChart(){
 const el=$("#chart");if(!el||el.hidden||!S.ov||!S.ov.auth)return;
 const ser=S.ov.auth.series,bk=S.ov.bucket,W=Math.max(300,el.clientWidth),H=240,m={l:44,r:6,t:12,b:28},iw=W-m.l-m.r,ih=H-m.t-m.b;
 const ym=niceMax(Math.max(1,...ser.map(s=>s.accept+s.reject))),y=v=>m.t+ih-v/ym*ih;
 const step=iw/ser.length,bw=Math.max(1,Math.min(26,step-Math.max(1,Math.min(6,step*.28)))),rad=bw>=8?4:bw>=4?2:0;
 let s=`<svg width="${W}" height="${H}" role="img" aria-label="Godkända och nekade autentiseringar per period. Tabellvy finns via knappen Visa tabell.">
  <defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6" style="fill:var(--c-rej)"/><rect width="2.2" height="6" style="fill:var(--surface);opacity:.55"/></pattern></defs>`;
 for(let i=0;i<=4;i++){const v=ym*i/4,yy=Math.round(y(v))+.5;s+=`<line class="grid" x1="${m.l}" x2="${W-m.r}" y1="${yy}" y2="${yy}"/><text class="yl" x="${m.l-8}" y="${yy+4}">${nf.format(v)}</text>`}
 const every=Math.max(1,Math.ceil(ser.length/Math.max(2,Math.floor(iw/74))));
 ser.forEach((d,i)=>{
  const x=m.l+i*step+(step-bw)/2,base=m.t+ih,ha=d.accept/ym*ih,hr=d.reject/ym*ih,gap=ha>0&&hr>0?2:0;
  if(ha>0)s+=hr>0?`<rect class="acc" x="${x}" y="${base-ha}" width="${bw}" height="${ha}"/>`:`<path class="acc" d="${barPath(x,base-ha,bw,ha,rad)}"/>`;
  if(hr>0){const h=Math.max(1,hr-gap);s+=`<path class="rej" d="${barPath(x,base-ha-gap-h,bw,h,rad)}"/>`}
  if(i%every===0)s+=`<text class="xl" x="${m.l+i*step+step/2}" y="${H-8}">${esc(bucketLabel(d.t,bk))}</text>`;
 });
 s+=`<line class="axis" x1="${m.l}" x2="${W-m.r}" y1="${m.t+ih+.5}" y2="${m.t+ih+.5}"/><rect class="hl" id="chl" x="0" y="${m.t}" width="${step}" height="${ih}" visibility="hidden"/></svg><div class="tip" id="ctip" hidden></div>`;
 el.innerHTML=s;
 const svg=el.querySelector("svg"),tip=$("#ctip"),hl=$("#chl");
 svg.onpointermove=e=>{const r=svg.getBoundingClientRect(),px=e.clientX-r.left;
  if(px<m.l||px>W-m.r){tip.hidden=true;hl.setAttribute("visibility","hidden");return}
  const i=Math.min(ser.length-1,Math.floor((px-m.l)/step)),d=ser[i];
  hl.setAttribute("x",m.l+i*step);hl.setAttribute("visibility","visible");
  tip.innerHTML=`<div class="tt"></div><div class="tr"><i class="k acc"></i><b>${nf.format(d.accept)}</b><span>Godkända</span></div><div class="tr"><i class="k rej"></i><b>${nf.format(d.reject)}</b><span>Nekade</span></div>`;
  tip.querySelector(".tt").textContent=bucketLabel(d.t,bk,true);tip.hidden=false;
  const tw=tip.offsetWidth,cx=m.l+i*step+step/2;tip.style.left=Math.max(0,Math.min(W-tw,cx+12+tw>W?cx-tw-12:cx+12))+"px";tip.style.top=m.t+4+"px"};
 svg.onpointerleave=()=>{tip.hidden=true;hl.setAttribute("visibility","hidden")};
}
let rsz;window.addEventListener("resize",()=>{clearTimeout(rsz);rsz=setTimeout(drawChart,120)});
function openUser(n){if(S.known.has(n))go("users",n);else addUnknown(n)}

/* ── Unknown users ── */
async function addUnknown(name){
 const mac=normMac(name)!=null;
 const res=await modal(`<form method="dialog" autocomplete="off"><h2>Lägg till <span class="mono">${esc(name)}</span></h2>
  <p class="muted" style="margin:4px 0 0">Namnet finns inte i databasen men har försökt logga in.${mac?" Det ser ut som en MAC-adress.":""}</p>
  <div class="choices" id="uchoice">${[["mab","MAB-användare","Namn och lösenord sätts till namnet i klartext, som en switch skickar vid MAB."],
   ["ipsk","MAB med iPSK","Som MAB, plus en egen wifi-nyckel (iPSK) i svarsattributen."],
   ["form","Vanlig användare","Öppnar formuläret med namnet ifyllt så att du kan välja lösenord och attribut."]]
   .map(([k,t,d])=>`<label class="choice"><input type="radio" name="uk" value="${k}"${k===(mac?"mab":"form")?" checked":""}><span><b>${t}</b><span class="hint">${d}</span></span></label>`).join("")}</div>
  <div class="fld"><label for="ukg">Grupp <span class="muted">(valfritt)</span></label><input id="ukg" list="groupList" placeholder="t.ex. skrivare"></div>
  <div id="ukpsk" hidden><div class="fgrid">
   <div class="fld"><label for="ukv">Tillverkare</label><select id="ukv">${Object.keys(IPSK_VENDORS).map(v=>`<option>${esc(v)}</option>`).join("")}</select></div>
   <div class="fld"><label for="ukf">Format</label><select id="ukf"><option>ascii</option><option>hex</option></select></div>
   <div class="fld full"><label for="ukk">Nyckel (PSK)</label><div class="pwline"><input id="ukk" class="mono" value="${genPw(16)}"><button type="button" class="icon" id="ukgen" title="Generera">${ICON.dice}</button></div>
    <p class="hint">Wifi-lösenordet för klienten. Format hex gäller bara Cisco. Generisk (Tunnel-Password) fungerar med hostapd-baserade AP:er som OpenWrt och TP-Link Omada.</p></div></div></div>
  <p class="err" id="ukerr"></p>
  <div class="dacts"><button type="button" class="btn" data-cancel>Avbryt</button><button class="btn pri" id="ukok">Skapa användare</button></div></form>`,
 (d,fin)=>{
  const sel=()=>d.querySelector("[name=uk]:checked").value;
  const upd=()=>{$("#ukpsk").hidden=sel()!=="ipsk";$("#ukok").textContent=sel()==="form"?"Öppna formulär":"Skapa användare"};
  $("#uchoice").onchange=upd;upd();$("#ukgen").onclick=()=>{$("#ukk").value=genPw(16)};
  d.querySelector("form").onsubmit=async e=>{e.preventDefault();$("#ukerr").textContent="";
   const v=sel(),grp=$("#ukg").value.trim(),groups=grp?[{groupname:grp,priority:1}]:[];
   if(v==="form")return fin({form:true,groups});
   const body={name,password:name,password_type:"Cleartext-Password",groups,check:[],reply:[]};
   if(v==="ipsk"){const o={vend:$("#ukv").value,k:$("#ukk").value,f:$("#ukf").value},er=pskCheck(o);
    if(er){$("#ukerr").textContent=er;return}
    body.reply=IPSK_VENDORS[o.vend](o.k,o.f).map(([attribute,op,value])=>({attribute,op,value}))}
   $("#ukok").disabled=true;
   try{await api("/api/user/save",body);fin({created:v})}catch(x){$("#ukerr").textContent=x.message;$("#ukok").disabled=false}}});
 if(!res)return;
 if(res.form){S.prefill={name,groups:res.groups};return go("users","+")}
 await refreshLists();toast(`${name} lades till som ${res.created==="ipsk"?"MAB-användare med iPSK":"MAB-användare"}.`);route();
}

/* ── Shared attribute editor ── */
function attrBlock(id,rows,ops,defOp){
 const r=(x={})=>`<div class="ar"><input list="attrList" value="${esc(x.attribute||"")}" placeholder="Attribut" aria-label="Attribut">
  <select aria-label="Operator">${ops.map(o=>`<option${o===(x.op||defOp)?" selected":""}>${esc(o)}</option>`).join("")}</select>
  <input value="${esc(x.value||"")}" placeholder="Värde" aria-label="Värde"><button type="button" class="x" data-del title="Ta bort rad">${ICON.x}</button></div>`;
 return `<div class="attrs" id="${id}" data-ops="${esc(JSON.stringify(ops))}" data-def="${esc(defOp)}">
  ${rows.length?`<div class="ar hd"><span>Attribut</span><span>Op</span><span>Värde</span><span></span></div>`:""}
  <div class="rows">${rows.map(r).join("")}</div>
  ${rows.length?"":`<p class="hint rowsEmpty" style="margin:0 0 6px">Inga attribut.</p>`}
  <button type="button" class="btn sm ghost" data-addrow>${ICON.plus} Lägg till rad</button></div>`;
}
function addRow(box,x={}){
 const ops=JSON.parse(box.dataset.ops),def=box.dataset.def;
 if(!box.querySelector(".hd"))box.insertAdjacentHTML("afterbegin",`<div class="ar hd"><span>Attribut</span><span>Op</span><span>Värde</span><span></span></div>`);
 box.querySelector(".rowsEmpty")?.remove();
 box.querySelector(".rows").insertAdjacentHTML("beforeend",`<div class="ar"><input list="attrList" value="${esc(x.attribute||"")}" placeholder="Attribut" aria-label="Attribut">
  <select aria-label="Operator">${ops.map(o=>`<option${o===(x.op||def)?" selected":""}>${esc(o)}</option>`).join("")}</select>
  <input value="${esc(x.value||"")}" placeholder="Värde" aria-label="Värde"><button type="button" class="x" data-del title="Ta bort rad">${ICON.x}</button></div>`);
 return box.querySelector(".rows").lastElementChild;
}
function readRows(id){return $$("#"+id+" .rows .ar").map(r=>{const[a,o,v]=r.querySelectorAll("input,select");return{attribute:a.value.trim(),op:o.value,value:v.value.trim()}}).filter(x=>x.attribute||x.value)}
function mergeRows(id,rows){
 const box=$("#"+id);
 for(const[a,o,v]of rows){
  const ex=o==="+="?null:$$(".rows .ar",box).find(r=>r.querySelector("input").value.trim()===a);
  if(ex){ex.querySelector("select").value=o;ex.querySelectorAll("input")[1].value=v}
  else addRow(box,{attribute:a,op:o,value:v});
 }
}
async function applyPreset(pre,p,soft){
 let v={};if(p.ask){v=await ask(p.label,typeof p.ask==="function"?p.ask():p.ask,"Lägg till",p.intro?esc(p.intro):"",p.check);if(!v)return}
 const r=p.add(v);if(soft&&r.reply)r.reply=r.reply.map(([a,o,val])=>[a,o===":="?"=":o,val]);
 if(r.remove)for(const id of[pre+"reply",pre+"check"])$$("#"+id+" .rows .ar").forEach(row=>{const[a,,val]=row.querySelectorAll("input,select");if(r.remove(a.value.trim(),val.value.trim()))row.remove()});
 if(r.reply)mergeRows(pre+"reply",r.reply);if(r.check)mergeRows(pre+"check",r.check);markDirty();toast(p.label+" lades till. Spara för att verkställa.");
}
function wireAttrs(root){
 root.addEventListener("click",e=>{
  const d=e.target.closest("[data-del]");if(d){d.closest(".ar").remove();markDirty();return}
  const a=e.target.closest("[data-addrow]");if(a){const row=addRow(a.closest(".attrs"));row.querySelector("input").focus();markDirty()}
 });
}
function markDirty(){if(!S.dirty){S.dirty=true;const d=$("#dirty");if(d)d.hidden=false}}

/* ── Users ── */
function userFilter(u){
 const q=S.uq.toLowerCase();
 if(q&&!(u.name.toLowerCase().includes(q)||(u.fullname||"").toLowerCase().includes(q)||(u.department||"").toLowerCase().includes(q)||u.groups.some(g=>g.toLowerCase().includes(q))))return false;
 return S.ufilter==="all"||S.ufilter==="off"&&u.disabled||S.ufilter==="on"&&u.online||S.ufilter==="nopw"&&!u.pwtype;
}
function userRow(u){
 const sub=[u.fullname||null,u.groups.length?u.groups.join(", "):null,u.pwtype?PW_SHORT[u.pwtype]||u.pwtype:"inget lösenord",u.last_auth?ago(u.last_auth):null].filter(Boolean).join(" · ");
 return `<button class="row${u.name===S.sel?" sel":""}${u.disabled?" off":""}" data-name="${esc(u.name)}">
  <span class="av${u.disabled?" off":""}">${esc(initials(u.name))}${u.online?"<i title='Online'></i>":""}</span>
  <span class="main"><span class="nm">${esc(u.name)}</span><span class="sub">${esc(sub)}</span></span>
  ${u.disabled?'<span class="badge bad">Spärrad</span>':""}</button>`;
}
function renderUserList(){
 const l=S.users.filter(userFilter);
 $("#ulist").innerHTML=l.length?l.slice(0,1500).map(userRow).join(""):`<p class="empty">${S.users.length?"Inga träffar.":"Inga användare än."}</p>`;
 $("#ucount").textContent=l.length===S.users.length?`${l.length} användare`:`${l.length} av ${S.users.length}`;
}
async function vUsers(){
 if(!$("#ulist")){
  view(`<div class="split"><aside class="panel side">
   <div class="ph">Användare<span class="sp"></span><button class="btn pri sm" id="unew">${ICON.plus} Ny användare</button></div>
   <div class="search">${ICON.search}<input id="uq" placeholder="Sök användare, namn eller grupp" value="${esc(S.uq)}" aria-label="Sök användare"></div>
   <div class="filters" id="ufil">${[["all","Alla"],["on","Online"],["off","Spärrade"],["nopw","Utan lösenord"]].map(([k,l])=>`<button data-f="${k}" aria-pressed="${S.ufilter===k}">${l}</button>`).join("")}</div>
   <div class="list" id="ulist"></div><div class="count" id="ucount"></div></aside>
   <section id="ued"></section></div>`);
  $("#uq").oninput=e=>{S.uq=e.target.value;renderUserList()};
  $("#ufil").onclick=e=>{const b=e.target.closest("button");if(!b)return;S.ufilter=b.dataset.f;$$("#ufil button").forEach(x=>x.setAttribute("aria-pressed",x===b));renderUserList()};
  $("#ulist").onclick=e=>{const r=e.target.closest(".row");if(r)go("users",r.dataset.name)};
  $("#unew").onclick=()=>go("users","+");
 }
 $$("#ufil button").forEach(x=>x.setAttribute("aria-pressed",x.dataset.f===S.ufilter));
 $("#view .split").classList.toggle("detail",!!S.sel);if(S.sel&&innerWidth<1000)scrollTo(0,0);
 S.liveHook=()=>{renderUserList();const us=$("#usess");if(us&&us.reload)us.reload(false,true)};
 renderUserList();
 if(S.sel==="+"){const p=S.prefill;S.prefill=null;return userEditor(null,p?{prefill:true,name:p.name,groups:p.groups||[],reply:[],check:[],password:null}:undefined)}
 if(S.sel)return loadUser(S.sel);
 $("#ued").innerHTML=`<div class="panel"><p class="empty">Välj en användare i listan eller skapa en ny.</p></div>`;
}
async function loadUser(name){
 $("#ued").innerHTML='<div class="panel"><p class="muted">Hämtar…</p></div>';
 try{userEditor(await api("/api/user?name="+encodeURIComponent(name)))}
 catch(e){$("#ued").innerHTML=`<div class="panel"><div class="note bad" style="margin:0">${esc(e.message)}</div></div>`}
}
function groupChip(g,pr,cls="g"){return `<span class="chip ${cls}" data-name="${esc(g)}"><span>${esc(g)}</span><input class="pr mono" type="number" value="${esc(pr)}" title="Prioritet (lägst först)" aria-label="Prioritet"><button type="button" class="x" data-rmchip title="Ta bort">${ICON.x}</button></span>`}
function userEditor(u,copyFrom){
 S.dirty=false;
 const src=u||copyFrom, isNew=!u;
 const pwt=src&&src.password?src.password.type:CFG.defaultPwType;
 const createTypes=CFG.pwTypes.includes(pwt)?CFG.pwTypes:[pwt,...CFG.pwTypes];
 const ginfo=(src?src.groups:[]).map(g=>g.groupname);
 $("#ued").innerHTML=`<form class="panel" id="uform" autocomplete="off">
  <div class="ed-head">${ICON_BACK("users","Användare")}<h2>${isNew?(copyFrom&&!copyFrom.prefill?"Kopia av "+esc(copyFrom.name):"Ny användare"):esc(u.name)}</h2>
   ${u?(u.disabled?'<span class="badge bad">Spärrad</span>':'<span class="badge ok">Aktiv</span>'):""}
   ${u&&u.sessions&&u.sessions.some(s=>!s.acctstoptime)?'<span class="badge acc">Online</span>':""}
   <span class="sp"></span><span class="dirty" id="dirty" hidden>Osparade ändringar</span>
   ${u&&u.sessions&&u.sessions.some(s=>!s.acctstoptime)?`<button type="button" class="btn sm" id="udeauth">Avautentisera</button>`:""}</div>
  ${isNew?"":`<p class="hint" style="margin:0 0 4px">${u.groups.length?"Medlem i "+u.groups.map(g=>esc(g.groupname)).join(", "):"Ingen grupp"}</p>`}
  <div class="sec" style="border:0;margin-top:8px;padding-top:4px"><div class="fgrid">
   <div><label for="uname">Användarnamn</label><input id="uname" class="mono" value="${esc(isNew?(copyFrom&&copyFrom.prefill?copyFrom.name:""):u.name)}" placeholder="t.ex. anna.s eller aabbccddeeff" required>
    ${isNew?`<p class="hint">För MAB används MAC-adressen som namn. <button type="button" class="link" id="mab">Fyll i från MAC…</button></p>`:""}</div>
   <div><label>Status</label><div class="seg status" id="ustatus"><button type="button" data-v="0" aria-pressed="${!(src&&src.disabled)}">Aktiverad</button><button type="button" data-v="1" aria-pressed="${!!(src&&src.disabled)}">Spärrad</button></div>
    <p class="hint">Spärrad lägger till <span class="mono">Auth-Type := Reject</span>.</p></div>
   <div class="full"><label for="upw">Lösenord</label>
    <div class="pwline"><select id="upwt" aria-label="Lösenordstyp">${createTypes.map(t=>`<option${t===pwt?" selected":""}>${esc(t)}</option>`).join("")}</select>
     <input id="upw" type="password" class="mono" placeholder="${u&&u.password?"Lämna tomt för att behålla nuvarande":"Nytt lösenord"}" autocomplete="new-password">
     <button type="button" class="icon" id="pwshow" title="Visa/dölj">${ICON.eye}</button><button type="button" class="icon" id="pwgen" title="Generera lösenord">${ICON.dice}</button></div>
    <p class="hint" id="pwhelp"></p>
    ${u&&u.password?`<p class="hint">Nuvarande: <span class="badge">${esc(u.password.type)}</span>
      ${u.password.value!=null?`<span class="secret"><span class="mono" id="curpw">••••••••</span><button type="button" class="link" id="revpw">visa</button></span>`:""}
      · <label style="display:inline;font-weight:400;color:inherit"><input type="checkbox" id="rmpw" style="width:auto;vertical-align:-2px"> ta bort lösenordet</label></p>`:
      u?`<p class="hint" style="color:var(--warn)">Användaren har inget lösenord. Det är normalt för MAB eller certifikatbaserad EAP-TLS.</p>`:""}
   </div></div></div>

  ${CFG.userinfo?(()=>{const i=(u&&u.info)||{};return `<div class="sec"><h3>Användarinformation <span class="badge">${esc(CFG.userinfoTable||"radpanel_userinfo")}</span></h3>
   <div class="fgrid">
    <div><label for="ifn">Namn</label><input id="ifn" value="${esc(i.fullname||"")}" maxlength="128" autocomplete="off"></div>
    <div><label for="iem">E-post</label><input id="iem" type="email" value="${esc(i.email||"")}" maxlength="128" autocomplete="off"></div>
    <div><label for="iph">Telefon</label><input id="iph" type="tel" value="${esc(i.phone||"")}" maxlength="32" autocomplete="off"></div>
    <div><label for="idp">Avdelning</label><input id="idp" value="${esc(i.department||"")}" maxlength="64" autocomplete="off"></div>
    <div class="full"><label for="icm">Kommentar</label><textarea id="icm" rows="2" maxlength="253">${esc(i.comment||"")}</textarea></div>
   </div>${i.createdate?`<p class="hint">Skapad ${esc(fmtDate(i.createdate))}${i.updatedate?" · ändrad "+esc(fmtDate(i.updatedate)):""}</p>`:""}</div>`})():""}
  <div class="sec"><h3>Grupper</h3>
   <div class="chips" id="ugroups">${(src?src.groups:[]).map(g=>groupChip(g.groupname,g.priority)).join("")||'<span class="hint nogrp" style="margin:0">Ingen grupp.</span>'}</div>
   <div class="addchip"><input id="gadd" list="groupList" placeholder="Lägg till grupp (befintlig eller ny)"><button type="button" class="btn sm" id="gaddb">${ICON.plus} Lägg till</button></div>
   <div class="inherit" id="inherit"></div>
  </div>

  <div class="sec"><h3>Snabbval</h3><div class="presets" id="presets">${PRESETS.map((p,i)=>`<button type="button" class="btn" data-p="${i}">${ICON.plus} ${esc(p.label)}</button>`).join("")}</div></div>

  <div class="sec"><h3>Svarsattribut <span class="badge">radreply</span></h3>
   <p class="hint" style="margin:-4px 0 10px">Skickas till NAS:en i Access-Accept, till exempel VLAN, ACL, sessionstid eller behörighetsnivå.</p>
   ${attrBlock("ureply",src?src.reply:[],CFG.replyOps,":=")}</div>
  <div class="sec"><h3>Kontrollattribut <span class="badge">radcheck</span></h3>
   <p class="hint" style="margin:-4px 0 10px">Villkor som måste vara uppfyllda för inloggning, till exempel MAC-låsning, utgångsdatum eller max antal sessioner.</p>
   ${attrBlock("ucheck",src?src.check:[],CFG.checkOps,":=")}</div>

  <p class="err" id="uerr"></p>
  <div class="acts"><button class="btn pri" id="usave">${isNew?"Skapa användare":"Spara ändringar"}</button>
   ${u?`<button type="button" class="btn" id="ucopy">Kopiera som ny</button>`:`<button type="button" class="btn" id="ucancel">Avbryt</button>`}
   <span class="sp"></span>${u?`<button type="button" class="btn bad" id="udel">Ta bort användare</button>`:""}</div>
 </form>
 ${u?`<div class="panel" style="margin-top:18px"><h2>Sessioner</h2><div id="usess"></div></div>
 <div class="panel" style="margin-top:18px"><h2>Autentiseringar</h2><div id="uauth"></div></div>`:""}`;

 const f=$("#uform");let confirmNoPw=false;
 wireAttrs(f);
 f.addEventListener("input",markDirty);f.addEventListener("change",markDirty);
 const help=()=>{$("#pwhelp").textContent=PW_HELP[$("#upwt").value]||""};help();$("#upwt").onchange=help;
 $("#pwshow").onclick=()=>{const p=$("#upw");p.type=p.type==="password"?"text":"password"};
 $("#pwgen").onclick=()=>{const p=$("#upw");p.value=genPw();p.type="text";markDirty();navigator.clipboard?.writeText(p.value).then(()=>toast("Lösenordet genererades och kopierades."),()=>toast("Lösenordet genererades."))};
 if($("#revpw"))$("#revpw").onclick=e=>{const c=$("#curpw"),show=c.textContent.startsWith("•");c.textContent=show?u.password.value:"••••••••";e.target.textContent=show?"dölj":"visa"};
 $("#ustatus").onclick=e=>{const b=e.target.closest("button");if(!b)return;$$("#ustatus button").forEach(x=>x.setAttribute("aria-pressed",x===b));markDirty()};
 if($("#mab"))$("#mab").onclick=async()=>{const v=await ask("MAB-användare",[{n:"m",l:"MAC-adress",ph:"aa:bb:cc:dd:ee:ff",fn:normMac,msg:"Ange en MAC-adress med 12 hexsiffror."},
   {n:"f",l:"Format",options:["aabbccddeeff","aa-bb-cc-dd-ee-ff","aa:bb:cc:dd:ee:ff","AA-BB-CC-DD-EE-FF"],v:"aabbccddeeff",help:"Cisco MAB skickar som standard aabbccddeeff (mab request format attribute 1 ändrar det)."}],"Fyll i",
   "Namn och lösenord sätts till MAC-adressen i klartext, vilket är vad Cisco-switchar skickar vid MAB.");
  if(!v)return;const h=normMac(v.m,"");const m={"aabbccddeeff":h,"aa-bb-cc-dd-ee-ff":normMac(h,"-"),"aa:bb:cc:dd:ee:ff":normMac(h,":"),"AA-BB-CC-DD-EE-FF":normMac(h,"-").toUpperCase()}[v.f];
  $("#uname").value=m;$("#upwt").value="Cleartext-Password";$("#upw").value=m;$("#upw").type="text";help();markDirty()};
 // groups
 const gbox=$("#ugroups");
 const showInherit=()=>{const names=$$(".chip",gbox).map(c=>c.dataset.name);
  $("#inherit").innerHTML=names.length?"Gruppattribut som också gäller: "+names.map(n=>{const g=S.groups.find(x=>x.name===n);return `<a class="link" data-grp="${esc(n)}">${esc(n)}</a> <span class="muted">(${g?g.check+g.reply:0} attr)</span>`}).join(", "):""};
 const addGroup=()=>{const n=$("#gadd").value.trim();if(!n)return;if($$(".chip",gbox).some(c=>c.dataset.name===n)){toast("Användaren är redan med i gruppen.");return}
  gbox.querySelector(".nogrp")?.remove();gbox.insertAdjacentHTML("beforeend",groupChip(n,$$(".chip",gbox).length+1));$("#gadd").value="";markDirty();showInherit();
  if(!S.groups.some(g=>g.name===n))toast(`Gruppen ${n} skapas när du sparar. Lägg till attribut på fliken Grupper.`)};
 $("#gaddb").onclick=addGroup;$("#gadd").onkeydown=e=>{if(e.key==="Enter"){e.preventDefault();addGroup()}};
 gbox.onclick=e=>{const x=e.target.closest("[data-rmchip]");if(x){x.closest(".chip").remove();if(!$$(".chip",gbox).length)gbox.innerHTML='<span class="hint nogrp" style="margin:0">Ingen grupp.</span>';markDirty();showInherit()}};
 $("#inherit").onclick=e=>{const a=e.target.closest("[data-grp]");if(a)go("groups",a.dataset.grp)};
 showInherit();
 // presets
 $("#presets").onclick=e=>{const b=e.target.closest("[data-p]");if(b)applyPreset("u",PRESETS[+b.dataset.p])};
 // save
 f.onsubmit=async e=>{e.preventDefault();$("#uerr").textContent="";
  const body={original:u?u.name:null,name:$("#uname").value.trim(),password:$("#upw").value,password_type:$("#upwt").value,
   remove_password:!!($("#rmpw")&&$("#rmpw").checked),disabled:$("#ustatus [aria-pressed=true]").dataset.v==="1",
   groups:$$(".chip",gbox).map(c=>({groupname:c.dataset.name,priority:+c.querySelector(".pr").value||1})),
   check:readRows("ucheck"),reply:readRows("ureply")};
  if(CFG.userinfo)body.info={fullname:$("#ifn").value,email:$("#iem").value,phone:$("#iph").value,department:$("#idp").value,comment:$("#icm").value};
  if(!body.name)return $("#uerr").textContent="Ange ett användarnamn.";
  if(isNew&&!body.password&&!body.groups.length&&!confirmNoPw)
   {confirmNoPw=true;return $("#uerr").textContent="Användaren har inget lösenord. Klicka Skapa igen om det är meningen (t.ex. EAP-TLS)."}
  const b=$("#usave");b.disabled=true;
  const nowDis=body.disabled&&!(u&&u.disabled);
  try{const r=await api("/api/user/save",body);S.dirty=false;await refreshLists();toast(isNew?"Användaren skapades.":"Ändringarna sparades.");
   if(S.sel===r.name)loadUser(r.name);else go("users",r.name);
   if(nowDis){const act=await activeSessions(r.name).catch(()=>[]);
    if(act.length&&await confirmBox("Avautentisera?",`<b class="mono">${esc(r.name)}</b> är nu spärrad men har ${act.length===1?"en aktiv session":act.length+" aktiva sessioner"}. Spärren gäller först vid nästa inloggning.`,{ok:"Avautentisera…"}))
     deauthDialog(act,()=>{if(S.sel===r.name)loadUser(r.name)})}}
  catch(x){$("#uerr").textContent=x.message}finally{b.disabled=false}};
 if($("#ucancel"))$("#ucancel").onclick=()=>{S.dirty=false;go("users")};
 if($("#udeauth"))$("#udeauth").onclick=async()=>{try{deauthDialog(await activeSessions(u.name),()=>loadUser(u.name))}catch(x){toast(x.message,true)}};
 if($("#ucopy"))$("#ucopy").onclick=async()=>{if(!(await guard()))return;history.replaceState(null,"","#/users/+");lastHash=location.hash;S.sel="+";renderUserList();
  userEditor(null,{...u,name:u.name,password:null});$("#uname").focus()};
 if($("#udel"))$("#udel").onclick=async()=>{
  if(!(await confirmBox("Ta bort användare",`Alla rader för <b class="mono">${esc(u.name)}</b> i radcheck, radreply och radusergroup tas bort. Historik i radacct och radpostauth finns kvar.`)))return;
  try{await api("/api/user/delete",{name:u.name});S.dirty=false;await refreshLists();toast("Användaren togs bort.");go("users")}catch(x){toast(x.message,true)}};
 if(u){S.pg.usess.page=1;S.pg.uauth.page=1;
  wireClose(paged($("#usess"),{url:"/api/sessions",st:S.pg.usess,params:()=>({user:u.name}),head:sessHead(false),row:sessRow(false),empty:"Inga sessioner i perioden.",errHint:"radacct används kanske inte."}));
  paged($("#uauth"),{url:"/api/postauth",st:S.pg.uauth,params:()=>({user:u.name}),head:authHead(false),row:authRow(false),empty:"Inga autentiseringar i perioden.",errHint:"radpostauth används kanske inte."})}
 if(isNew)$("#uname").focus();
}

/* ── Groups ── */
function renderGroupList(){
 if(!$("#glist"))return;
 const q=S.gq.toLowerCase(),l=S.groups.filter(g=>!q||g.name.toLowerCase().includes(q)),c=S.catch;
 const pin=`<button class="row pin${S.tab==="catchall"?" sel":""}" data-catch><span class="av g star">★</span>
  <span class="main"><span class="nm">Standardregel</span><span class="sub">Catch all · ${c&&c.enabled?(c.mode==="accept-mab"?"släpper in okända MAB-klienter":"standardattribut"):"avstängd"}</span></span>
  ${c&&c.enabled?'<span class="badge ok">På</span>':'<span class="badge">Av</span>'}</button>`;
 $("#glist").innerHTML=pin+(l.length?l.map(g=>`<button class="row${g.name===S.sel?" sel":""}" data-name="${esc(g.name)}"><span class="av g">${esc(initials(g.name))}</span>
  <span class="main"><span class="nm">${esc(g.name)}</span><span class="sub">${g.members} medlemmar · ${g.check+g.reply} attribut</span></span></button>`).join("")
  :`<p class="empty">${S.groups.length?"Inga träffar.":"Inga grupper än."}</p>`);
}
async function vGroups(){
 if(!$("#glist")){
  view(`<div class="split"><aside class="panel side">
   <div class="ph">Grupper<span class="sp"></span><button class="btn pri sm" id="gnew">${ICON.plus} Ny grupp</button></div>
   <div class="search">${ICON.search}<input id="gq" placeholder="Sök grupp" value="${esc(S.gq)}" aria-label="Sök grupp"></div>
   <div class="list" id="glist"></div></aside><section id="ged"></section></div>`);
  $("#gq").oninput=e=>{S.gq=e.target.value;renderGroupList()};
  $("#glist").onclick=e=>{const r=e.target.closest(".row");if(!r)return;if(r.hasAttribute("data-catch"))go("catchall");else go("groups",r.dataset.name)};
  $("#gnew").onclick=()=>go("groups","+");
 }
 const catchMode=S.tab==="catchall";
 $("#view .split").classList.toggle("detail",!!S.sel||catchMode);if((S.sel||catchMode)&&innerWidth<1000)scrollTo(0,0);
 renderGroupList();
 if(catchMode)return loadCatchall();
 if(S.sel==="+")return groupEditor(null);
 if(S.sel){$("#ged").innerHTML='<div class="panel"><p class="muted">Hämtar…</p></div>';
  try{return groupEditor(await api("/api/group?name="+encodeURIComponent(S.sel)))}catch(e){$("#ged").innerHTML=`<div class="panel"><div class="note bad" style="margin:0">${esc(e.message)}</div></div>`;return}}
 $("#ged").innerHTML=`<div class="panel"><p class="empty">Välj en grupp i listan eller skapa en ny.</p>
  <div class="note" style="margin:0">Attribut på en grupp gäller alla medlemmar. Användarens egna attribut läses först. Grupper med lägre prioritet läses före grupper med högre.</div></div>`;
}
function groupEditor(g){
 S.dirty=false;const isNew=!g;
 $("#ged").innerHTML=`<form class="panel" id="gform" autocomplete="off">
  <div class="ed-head">${ICON_BACK("groups","Grupper")}<h2>${isNew?"Ny grupp":esc(g.name)}</h2><span class="sp"></span><span class="dirty" id="dirty" hidden>Osparade ändringar</span></div>
  <div class="sec" style="border:0;margin-top:8px;padding-top:4px"><div class="fgrid"><div><label for="gname">Gruppnamn</label><input id="gname" class="mono" value="${esc(isNew?"":g.name)}" placeholder="t.ex. anstallda-vlan20" required></div></div></div>
  <div class="sec"><h3>Snabbval</h3><div class="presets" id="gpresets">${PRESETS.map((p,i)=>`<button type="button" class="btn" data-p="${i}">${ICON.plus} ${esc(p.label)}</button>`).join("")}</div></div>
  <div class="sec"><h3>Svarsattribut <span class="badge">radgroupreply</span></h3>${attrBlock("greply",g?g.reply:[],CFG.replyOps,":=")}</div>
  <div class="sec"><h3>Kontrollattribut <span class="badge">radgroupcheck</span></h3>${attrBlock("gcheck",g?g.check:[],CFG.checkOps,":=")}</div>
  <div class="sec"><h3>Medlemmar <span class="badge" id="gmc">${g?g.members.length:0}</span></h3>
   <div class="chips" id="gmembers">${(g?g.members:[]).map(m=>groupChip(m.username,m.priority,"")).join("")||'<span class="hint nogrp" style="margin:0">Inga medlemmar.</span>'}</div>
   <div class="addchip"><input id="madd" list="userList" placeholder="Lägg till användare"><button type="button" class="btn sm" id="maddb">${ICON.plus} Lägg till</button></div>
   <p class="hint">Siffran är användarens prioritet för gruppen. Klicka på ett namn för att öppna användaren.</p></div>
  <p class="err" id="gerr"></p>
  <div class="acts"><button class="btn pri" id="gsave">${isNew?"Skapa grupp":"Spara ändringar"}</button>${isNew?`<button type="button" class="btn" id="gcancel">Avbryt</button>`:""}
   <span class="sp"></span>${g?`<button type="button" class="btn bad" id="gdel">Ta bort grupp</button>`:""}</div></form>`;
 const f=$("#gform");wireAttrs(f);f.addEventListener("input",markDirty);f.addEventListener("change",markDirty);
 const mbox=$("#gmembers"),cnt=()=>$("#gmc").textContent=$$(".chip",mbox).length;
 const addM=()=>{const n=$("#madd").value.trim();if(!n)return;if($$(".chip",mbox).some(c=>c.dataset.name===n))return toast("Användaren är redan medlem.");
  if(!S.users.some(u=>u.name===n))return toast(`Användaren ${n} finns inte. Skapa den först.`,true);
  mbox.querySelector(".nogrp")?.remove();mbox.insertAdjacentHTML("beforeend",groupChip(n,1,""));$("#madd").value="";cnt();markDirty()};
 $("#maddb").onclick=addM;$("#madd").onkeydown=e=>{if(e.key==="Enter"){e.preventDefault();addM()}};
 mbox.onclick=e=>{const x=e.target.closest("[data-rmchip]");if(x){x.closest(".chip").remove();if(!$$(".chip",mbox).length)mbox.innerHTML='<span class="hint nogrp" style="margin:0">Inga medlemmar.</span>';cnt();markDirty();return}
  const c=e.target.closest(".chip>span");if(c)go("users",c.parentElement.dataset.name)};
 $("#gpresets").onclick=e=>{const b=e.target.closest("[data-p]");if(b)applyPreset("g",PRESETS[+b.dataset.p])};
 f.onsubmit=async e=>{e.preventDefault();$("#gerr").textContent="";
  const body={original:g?g.name:null,name:$("#gname").value.trim(),check:readRows("gcheck"),reply:readRows("greply"),
   members:$$(".chip",mbox).map(c=>({username:c.dataset.name,priority:+c.querySelector(".pr").value||1}))};
  if(!body.name)return $("#gerr").textContent="Ange ett gruppnamn.";
  const b=$("#gsave");b.disabled=true;
  try{const r=await api("/api/group/save",body);S.dirty=false;await refreshLists();toast(isNew?"Gruppen skapades.":"Ändringarna sparades.");go("groups",r.name)}
  catch(x){$("#gerr").textContent=x.message}finally{b.disabled=false}};
 if($("#gcancel"))$("#gcancel").onclick=()=>{S.dirty=false;go("groups")};
 if($("#gdel"))$("#gdel").onclick=async()=>{
  const n=g.members.length;
  if(!(await confirmBox("Ta bort grupp",`Gruppens attribut tas bort${n?` och <b>${n}</b> användare lämnar gruppen`:""}. Användarna i sig finns kvar.`,{typed:n?g.name:null})))return;
  try{await api("/api/group/delete",{name:g.name});S.dirty=false;await refreshLists();toast("Gruppen togs bort.");go("groups")}catch(x){toast(x.message,true)}};
 if(isNew)$("#gname").focus();
}

/* ── NAS clients ── */
async function vNas(){
 view('<p class="muted">Hämtar…</p>');
 let l;try{l=S.nas=await api("/api/nas")}catch(e){return errView(e)}
 view(`<div class="panel"><div class="ph">NAS-klienter<span class="badge nas">${l.length}</span><span class="sp"></span><button class="btn pri sm" id="nnew">${ICON.plus} Ny NAS-klient</button></div>
  <div class="note warn">FreeRADIUS läser tabellen <span class="mono">nas</span> bara om <span class="mono">read_clients = yes</span> i mods-available/sql, och bara vid start. ${CFG.frRestart?'Starta om FreeRADIUS efter ändringar. <button class="link" id="nfr">Starta om nu</button>':`Starta om FreeRADIUS efter ändringar (<span class="mono">systemctl restart ${esc(CFG.frService)}</span>).`}</div>
  ${l.length?`<div class="sc"><table class="t"><thead><tr><th>Adress</th><th>Kortnamn</th><th>Typ</th><th>Hemlighet</th><th>Beskrivning</th><th></th></tr></thead><tbody>
  ${l.map(n=>`<tr><td class="mono">${esc(n.nasname)}</td><td>${esc(n.shortname||"")}</td><td><span class="badge">${esc(n.type||"")}</span></td>
   <td><span class="secret"><span class="mono" data-sec="${n.id}">••••••••</span><button class="link" data-rev="${n.id}">visa</button></span></td>
   <td class="muted">${esc(n.description||"")}</td><td class="num"><button class="btn sm" data-edit="${n.id}">Ändra</button> <button class="btn sm bad" data-del="${n.id}">Ta bort</button></td></tr>`).join("")}
  </tbody></table></div>`:'<p class="empty">Inga NAS-klienter i databasen. Klienter i clients.conf visas inte här.</p>'}</div>`);
 $("#nnew").onclick=()=>nasForm();
 if($("#nfr"))$("#nfr").onclick=()=>frDialog();
 $("#view").onclick=async e=>{const t=e.target.closest("[data-edit],[data-del],[data-rev]");if(!t)return;
  const n=l.find(x=>String(x.id)===(t.dataset.edit||t.dataset.del||t.dataset.rev));
  if(t.dataset.rev){const s=$(`[data-sec="${n.id}"]`),show=s.textContent.startsWith("•");s.textContent=show?n.secret:"••••••••";t.textContent=show?"dölj":"visa"}
  else if(t.dataset.edit)nasForm(n);
  else if(await confirmBox("Ta bort NAS-klient",`<span class="mono">${esc(n.nasname)}</span> (${esc(n.shortname||"")}) tas bort. Gäller efter omstart av FreeRADIUS.`)){
   try{await api("/api/nas/delete",{id:n.id});toast("NAS-klienten togs bort.");vNas();if(CFG.frRestart)frDialog("nas")}catch(x){toast(x.message,true)}}};
}
async function nasForm(n){
 const ok=await modal(`<form method="dialog" autocomplete="off"><h2>${n?"Ändra NAS-klient":"Ny NAS-klient"}</h2>
  <div class="fgrid">
   <div class="fld"><label for="nn">IP-adress eller nät</label><input id="nn" class="mono" value="${esc(n?n.nasname:"")}" placeholder="10.0.0.2 eller 10.0.0.0/24"></div>
   <div class="fld"><label for="ns">Kortnamn</label><input id="ns" value="${esc(n?n.shortname:"")}" placeholder="sw-core-1"></div>
   <div class="fld"><label for="nt">Typ</label><input id="nt" list="nasTypes" value="${esc(n?n.type:CFG.defaultNasType)}"><datalist id="nasTypes">${["cisco","juniper","mikrotik","other","computone","livingston","max40xx","multitech","netserver","pathras","patton","portslave","tc","usrhiper"].map(x=>`<option value="${x}">`).join("")}</datalist></div>
   <div class="fld"><label for="np">Portar <span class="muted">(valfritt)</span></label><input id="np" type="number" value="${esc(n&&n.ports!=null?n.ports:"")}"></div>
   <div class="fld full"><label for="nsec">Delad hemlighet</label><div class="pwline"><input id="nsec" class="mono" value="${esc(n?n.secret:"")}"><button type="button" class="icon" id="nsg" title="Generera">${ICON.dice}</button></div>
    <p class="hint">Samma värde som <span class="mono">key</span> i <span class="mono">radius server</span> på switchen.</p></div>
   <div class="fld full"><label for="nd">Beskrivning</label><input id="nd" value="${esc(n?n.description||"":"")}"></div>
   <div class="fld full"><label for="nv">Virtuell server <span class="muted">(valfritt)</span></label><input id="nv" class="mono" value="${esc(n?n.server||"":"")}" placeholder="default"></div>
  </div>
  <p class="err" id="nerr"></p><div class="dacts"><button type="button" class="btn" data-cancel>Avbryt</button><button class="btn pri" id="nsave">${n?"Spara":"Lägg till"}</button></div></form>`,
 (d,fin)=>{$("#nsg").onclick=()=>{$("#nsec").value=genPw(24)};
  d.querySelector("form").onsubmit=async e=>{e.preventDefault();$("#nerr").textContent="";
   try{await api("/api/nas/save",{id:n?n.id:null,nasname:$("#nn").value.trim(),shortname:$("#ns").value.trim(),type:$("#nt").value.trim(),
    ports:$("#np").value,secret:$("#nsec").value,description:$("#nd").value,server:$("#nv").value,community:n?n.community:null});fin(true)}
   catch(x){$("#nerr").textContent=x.message}}});
 if(ok&&CFG.frRestart){toast(n?"NAS-klienten sparades.":"NAS-klienten lades till.");vNas();frDialog("nas")}
 else if(ok){toast(n?"NAS-klienten sparades. Starta om FreeRADIUS.":"NAS-klienten lades till. Starta om FreeRADIUS.");vNas()}
}

/* ── Restarting FreeRADIUS ── */
async function frStatus(){
 if(!CFG.frRestart)return null;
 try{const s=S.fr=await api("/api/radius/status");const b=$("#frbtn");b.classList.toggle("need",!!s.needsRestart);
  b.title=s.needsRestart?"Starta om FreeRADIUS – NAS-klienter har ändrats sedan start":"Starta om FreeRADIUS";return s}catch(e){return null}}
function frState(s){
 const t=s.since?new Date(s.since*1000).toLocaleString(LOCALE,{dateStyle:"medium",timeStyle:"short"}):"";
 if(s.state==="active")return["ok",t?`Igång sedan ${t}`:"Igång"];
 if(s.state==="activating"||s.state==="reloading")return["","Startar"];
 if(s.state==="failed")return["bad","Har stoppats av ett fel"];
 if(s.state==="inactive")return["bad","Stoppad"];
 if(s.state==="not-found")return["bad",`Tjänsten ${s.service} finns inte på den här datorn`];
 return["","Status okänd"];
}
async function frDialog(reason){
 const s=await frStatus()||{state:"unknown",service:CFG.frService};
 const [cls,txt]=frState(s);
 const why=reason==="nas"?"FreeRADIUS läser NAS-klienterna bara vid start. Ändringen gäller efter en omstart."
  :s.needsRestart?"NAS-klienter har ändrats sedan FreeRADIUS startade.":"";
 await modal(`<form method="dialog"><h2>Starta om FreeRADIUS</h2>${why?`<p style="margin:6px 0 0">${why}</p>`:""}
  <div class="frst"><span class="dot ${cls}"></span><span><b>${esc(s.service||CFG.frService)}</b> · <span>${esc(txt)}</span></span></div>
  <p class="hint">Konfigurationen kontrolleras först. Om den innehåller fel startas FreeRADIUS inte om.</p>
  <p class="hint">Under omstarten, några sekunder, besvaras inga RADIUS-förfrågningar. Switchar och accesspunkter skickar om, men pågående EAP-inloggningar kan behöva börja om.</p>
  <div id="frerr" hidden><p class="err" id="frmsg"></p><pre class="mono frout" id="frout"></pre></div>
  <div class="dacts"><button type="button" class="btn" data-cancel>${reason==="nas"?"Senare":"Avbryt"}</button><button class="btn pri" id="frgo"${s.state==="not-found"?" disabled":""}>Starta om nu</button></div></form>`,
 (d,fin)=>{d.querySelector("form").onsubmit=async e=>{e.preventDefault();const b=$("#frgo");if(b.disabled)return;
  b.disabled=true;b.textContent="Startar om…";$("#frerr").hidden=true;
  try{const r=await api("/api/radius/restart",{});
   if(r.ok){fin(true);toast("FreeRADIUS startades om.");frStatus();return}
   $("#frmsg").textContent=r.error;const out=[r.hint,r.output].filter(Boolean).join("\n\n");
   $("#frout").textContent=out;$("#frout").hidden=!out;$("#frerr").hidden=false}
  catch(x){$("#frmsg").textContent=x.message;$("#frout").hidden=true;$("#frerr").hidden=false}
  b.disabled=false;b.textContent="Försök igen";frStatus()}});
}

/* ── Paged lists ── */
const HRANGES=[["24h","24 timmar"],["7d","7 dagar"],["30d","30 dagar"],["90d","90 dagar"],["365d","1 år"],["all","Allt"]];
function pagerHtml(p){
 if(p.pages<=1)return"";
 const out=[];let last=0;
 for(let n=1;n<=p.pages;n++)if(n===1||n===p.pages||Math.abs(n-p.page)<=2){if(n-last>1)out.push('<span class="gap">…</span>');
  out.push(`<button class="pg" data-pg="${n}"${n===p.page?' aria-current="page"':""}>${n}</button>`);last=n}
 return `<nav class="pager" aria-label="Sidor"><button class="pg" data-pg="${p.page-1}"${p.page<=1?" disabled":""} aria-label="Föregående sida">‹</button>${out.join("")}<button class="pg" data-pg="${p.page+1}"${p.page>=p.pages?" disabled":""} aria-label="Nästa sida">›</button></nav>`;
}
function paged(el,cfg){
 const st=cfg.st;
 el.innerHTML=`<div class="pbar"><label class="inl">Period <select data-k="hours">${HRANGES.map(([k,l])=>`<option value="${k}"${k===st.hours?" selected":""}>${l}</option>`).join("")}</select></label>
  <label class="inl">Per sida <select data-k="size">${[10,25,50,100,200].map(n=>`<option${n===st.size?" selected":""}>${n}</option>`).join("")}</select></label>
  <span class="sp"></span><span class="muted pinfo"></span></div><div class="pbody"><p class="muted">Hämtar…</p></div><div class="pfoot"></div>`;
 const body=el.querySelector(".pbody");
 const load=async silent=>{
  if(!silent)body.style.opacity=.55;
  const hs=el.querySelector("[data-k=hours]"),off=!!(cfg.hoursOff&&cfg.hoursOff());hs.disabled=off;hs.title=off?"Aktiva sessioner visas oavsett period":"";
  const q=new URLSearchParams({...cfg.params(),page:st.page,size:st.size,hours:st.hours});
  let r;try{r=await api(cfg.url+"?"+q)}
  catch(e){body.style.opacity=1;body.innerHTML=`<div class="note bad" style="margin:0">${esc(e.message)}${cfg.errHint?"<br>"+cfg.errHint:""}</div>`;el.querySelector(".pfoot").innerHTML="";el.querySelector(".pinfo").textContent="";return}
  st.page=r.page;body.style.opacity=1;
  body.innerHTML=r.rows.length?`<div class="sc"><table class="t"><thead><tr>${cfg.head.map(h=>`<th${h.startsWith("#")?' class="num"':""}>${h.replace(/^#/,"")}</th>`).join("")}</tr></thead><tbody>${r.rows.map(cfg.row).join("")}</tbody></table></div>`
   :`<p class="empty">${typeof cfg.empty==="function"?cfg.empty():cfg.empty}</p>`;
  const from=r.total?(r.page-1)*r.size+1:0,to=Math.min(r.total,r.page*r.size);
  el.querySelector(".pinfo").textContent=r.total?`${nf.format(from)}–${nf.format(to)} av ${nf.format(r.total)}`:"";
  el.querySelector(".pfoot").innerHTML=pagerHtml(r);
 };
 el.querySelector(".pbar").onchange=e=>{const k=e.target.dataset.k;if(!k)return;st[k]=k==="size"?+e.target.value:e.target.value;st.page=1;load()};
 el.querySelector(".pfoot").onclick=e=>{const b=e.target.closest("[data-pg]");if(!b||b.disabled)return;st.page=+b.dataset.pg;load();
  const top=el.getBoundingClientRect().top;if(top<70)window.scrollBy({top:top-90,behavior:"smooth"})};
 el.reload=(reset,silent)=>{if(reset)st.page=1;load(silent)};
 load();return el;
}
const sessHead=withUser=>[...(withUser?["Användare"]:[]),"NAS / port","IP / MAC","Start","Tid","Ner / upp","Status",""];
const sessRow=withUser=>s=>`<tr>${withUser?`<td>${userCell(s.username)}</td>`:""}<td class="mono">${esc(s.nasipaddress)}${s.nasid?`<div class="muted" title="NAS-Identifier">${esc(s.nasid)}</div>`:""}<div class="muted">${esc(s.nasportid||"")}</div></td>
 <td class="mono">${esc(s.framedipaddress||"–")}<div class="muted">${esc(s.callingstationid||"")}</div></td><td class="mono">${esc(fmtDate(s.acctstarttime))}</td>
 <td>${s.acctstoptime?dur(s.acctsessiontime):`<span data-live="${esc(s.acctstarttime)}">${liveDur(s.acctstarttime)}</span>`}</td><td class="mono">${bytes(s.acctoutputoctets)} / ${bytes(s.acctinputoctets)}</td>
 <td>${s.acctstoptime?`<span class="badge" title="Avslutad ${esc(fmtDate(s.acctstoptime))}">${esc(s.acctterminatecause||"Avslutad")}</span>`:'<span class="badge acc">Aktiv</span>'}</td>
 <td class="num acts-cell">${s.acctstoptime?"":(S.sess[s.radacctid]=s,`<button class="btn sm pri" data-deauth="${s.radacctid}">Avautentisera</button><button class="btn sm" data-close="${s.radacctid}" title="Markera som avslutad i databasen utan att kontakta NAS:en">Markera avslutad</button>`)}</td></tr>`;
const authHead=withUser=>["Tid",...(withUser?["Användare"]:[]),"Resultat"];
const authRow=withUser=>a=>`<tr><td class="mono">${esc(fmtDate(a.authdate))}</td>${withUser?`<td>${userCell(a.username)}</td>`:""}<td>${resBadge(a.reply)}</td></tr>`;
function wireClose(el){
 el.addEventListener("click",e=>{const d=e.target.closest("[data-deauth]");if(d)deauthDialog([S.sess[d.dataset.deauth]],()=>{el.reload();refreshLists().catch(()=>{})})});
 el.addEventListener("click",async e=>{const c=e.target.closest("[data-close]");if(!c)return;
  if(!(await confirmBox("Markera som avslutad","Sessionen markeras som avslutad i radacct (Admin-Reset) utan att NAS:en kontaktas. Klienten kopplas <b>inte</b> bort, men sessionen räknas inte längre mot Simultaneous-Use. Använd det för sessioner som hängt sig. Vill du koppla bort klienten, välj Avautentisera i stället.",{ok:"Markera avslutad"})))return;
  try{await api("/api/session/close",{id:+c.dataset.close});toast("Sessionen markerades som avslutad.");el.reload();refreshLists().catch(()=>{})}catch(x){toast(x.message,true)}});
}

/* ── Sessions ── */
async function vSessions(){
 view(`<div class="panel"><div class="ph">Sessioner<span class="sp"></span>
  <div class="seg" id="sseg"><button data-a="1" aria-pressed="${S.sactive}">Aktiva</button><button data-a="0" aria-pressed="${!S.sactive}">Alla</button></div></div>
  <div class="search" style="max-width:420px">${ICON.search}<input id="sq" placeholder="Användare, MAC, IP eller NAS" value="${esc(S.sq)}" aria-label="Sök sessioner"></div>
  <div id="stab"></div></div>`);
 const el=paged($("#stab"),{url:"/api/sessions",st:S.pg.sess,params:()=>({active:S.sactive?1:0,q:S.sq}),hoursOff:()=>S.sactive,
  head:sessHead(true),row:sessRow(true),empty:()=>S.sactive?"Inga aktiva sessioner.":"Inga sessioner i perioden.",errHint:"Kontrollera att accounting använder sql."});
 wireClose(el);S.liveHook=()=>el.reload(false,true);
 let t;$("#sq").oninput=e=>{S.sq=e.target.value;clearTimeout(t);t=setTimeout(()=>el.reload(true),250)};
 $("#sseg").onclick=e=>{const b=e.target.closest("button");if(!b)return;S.sactive=b.dataset.a==="1";$$("#sseg button").forEach(x=>x.setAttribute("aria-pressed",x===b));el.reload(true)};
}

/* ── Authentications ── */
async function vAuth(){
 view(`<div class="panel"><div class="ph">Autentiseringar <span class="badge">radpostauth</span><span class="sp"></span>
  <div class="seg" id="aseg">${[["","Alla"],["Access-Accept","Godkända"],["Access-Reject","Nekade"]].map(([k,l])=>`<button data-r="${k}" aria-pressed="${S.areply===k}">${l}</button>`).join("")}</div></div>
  <div class="search" style="max-width:420px">${ICON.search}<input id="aq" placeholder="Sök användarnamn" value="${esc(S.aq)}" aria-label="Sök autentiseringar"></div>
  <p class="hint" style="margin:-4px 0 12px">Namn markerade <span class="flag" style="cursor:default">${ICON.flag} Lägg till</span> finns inte i databasen. Klicka på namnet eller flaggan för att lägga till dem.</p>
  <div id="atab"></div></div>`);
 const el=paged($("#atab"),{url:"/api/postauth",st:S.pg.auth,params:()=>({reply:S.areply,q:S.aq}),head:authHead(true),row:authRow(true),
  empty:"Inga träffar i perioden.",errHint:"Kontrollera att post-auth använder sql i sites-enabled/default."});
 S.liveHook=()=>el.reload(false,true);
 let t;$("#aq").oninput=e=>{S.aq=e.target.value;clearTimeout(t);t=setTimeout(()=>el.reload(true),250)};
 $("#aseg").onclick=e=>{const b=e.target.closest("button");if(!b)return;S.areply=b.dataset.r;$$("#aseg button").forEach(x=>x.setAttribute("aria-pressed",x===b));el.reload(true)};
}

/* ── Audit log ── */
async function vAudit(){
 view('<p class="muted">Hämtar…</p>');
 let l;try{l=await api("/api/audit")}catch(e){return errView(e)}
 const cls=a=>/borttagen|stängd|misslyckad/.test(a)?"bad":/skapad|inloggning/.test(a)?"ok":"acc";
 view(`<div class="panel"><div class="ph">Granskningslogg<span class="sp"></span><a class="btn sm" href="/api/audit/download" download>${ICON.dl} Ladda ner</a></div>
  <p class="hint" style="margin:-6px 0 12px">Ändringar gjorda i panelen. Lösenord loggas aldrig. Ändringar direkt i databasen syns inte här.</p>
  ${l.length?`<div class="sc"><table class="t"><thead><tr><th>Tid</th><th>Av</th><th>Händelse</th><th>Objekt</th><th>Detaljer</th></tr></thead><tbody>
  ${l.map(a=>`<tr><td class="mono" style="white-space:nowrap">${esc(a.time)}</td><td>${esc(a.actor)}</td><td><span class="badge ${cls(a.action)}">${esc(a.action)}</span></td><td class="mono">${esc(a.target)}</td><td class="muted" style="font-size:12.5px">${esc(a.detail)}</td></tr>`).join("")}
  </tbody></table></div>`:'<p class="empty">Inga händelser än.</p>'}</div>`);
}

/* ── Disconnect ── */
S.sess={};
async function deauthDialog(list,after){
 if(!list||!list.length)return toast("Inga aktiva sessioner att avautentisera.");
 const n=list.length,s0=list[0],nases=[...new Set(list.map(s=>String(s.nasipaddress)))];
 await modal(`<form method="dialog"><h2>Avautentisera ${n>1?n+" sessioner":`<span class="mono">${esc(s0.username||"session")}</span>`}</h2>
  <p class="muted" style="margin:4px 0 0">Skickas till ${nases.length>1?"NAS:erna":"NAS:en"} <span class="mono">${nases.map(esc).join(", ")}</span> på UDP ${esc(CFG.coaPort)}${n===1&&s0.callingstationid?`, klient <span class="mono">${esc(s0.callingstationid)}</span>`:""}.</p>
  <div class="choices" id="dmode">${[["disconnect","Koppla bort","Disconnect-Request (RFC 5176). Sessionen avslutas och klienten måste autentisera igen. Fungerar med de flesta NAS:er."],
   ["reauth","Återautentisera (Cisco)","CoA reauthenticate. Porten är kvar uppe medan klienten autentiseras om och får nya attribut, till exempel nytt VLAN."],
   ["bounce","Studsa porten (Cisco)","CoA bounce-host-port. Porten tas ner och upp så att klienten hämtar ny DHCP-adress. Bara trådbundna portar."]]
   .map(([k,t,d],i)=>`<label class="choice"><input type="radio" name="dm" value="${k}"${i?"":" checked"}><span><b>${t}</b><span class="hint">${d}</span></span></label>`).join("")}</div>
  ${list.some(s=>!s.nasid)?`<div class="note warn" style="margin:12px 0 0">NAS-Identifier är okänt för ${list.length>1?list.filter(s=>!s.nasid).length+" av sessionerna":"sessionen"} och skickas inte. UniFi och vissa andra NAS:er kräver det och svarar då med NAK. Se <b>Databas</b> → NAS-Identifier.</div>`:""}
  <div class="dres" id="dres" hidden></div>
  <div class="dacts"><button type="button" class="btn" data-cancel>Avbryt</button><button class="btn pri" id="dok">Skicka</button></div></form>`,
 (d,fin)=>{let done=false;
  d.querySelector("form").onsubmit=async e=>{e.preventDefault();if(done)return fin(true);
   const mode=d.querySelector("[name=dm]:checked").value,b=$("#dok"),out=$("#dres");
   b.disabled=true;b.textContent="Skickar…";$("#dmode").hidden=true;out.hidden=false;let ok=0;
   for(const s of list){
    const line=document.createElement("div");line.className="dline";
    const who=`<span class="mono">${esc(s.callingstationid||s.username||s.acctsessionid||s.radacctid)}</span><span class="muted">${esc(s.nasipaddress)}${s.nasportid?" · "+esc(s.nasportid):""}</span>`;
    line.innerHTML=`<span class="spin"></span>${who}`;out.append(line);
    try{const r=await api("/api/session/deauth",{id:s.radacctid,mode});ok++;line.innerHTML=`<span class="badge ok">${esc(r.reply)}</span>${who}<div class="hint" style="flex-basis:100%;margin:0">Skickat: ${esc((r.sent||[]).join(", "))}${r.note?`<br><span style="color:var(--warn)">${esc(r.note)}</span>`:""}</div>`}
    catch(x){line.innerHTML=`<span class="badge bad">Misslyckades</span>${who}<div class="hint" style="flex-basis:100%;margin:0;color:var(--bad)">${esc(x.message)}</div>`}}
   done=true;b.disabled=false;b.textContent="Stäng";d.querySelector("[data-cancel]").hidden=true;
   toast(ok===n?(n>1?`${n} sessioner avautentiserades.`:"NAS:en bekräftade avautentiseringen."):`${ok} av ${n} lyckades.`,ok<n);
   if(ok&&after)setTimeout(after,1500)}});
}
async function activeSessions(user){
 const r=await api(`/api/sessions?user=${encodeURIComponent(user)}&active=1&size=200`);return r.rows;
}

/* ── Default rule (catch-all) ── */
const CATCH_PRESETS=["VLAN","Sessionstid","Inaktivitetstid","ACL (Filter-Id)"];
async function loadCatchall(){
 $("#ged").innerHTML='<div class="panel"><p class="muted">Hämtar…</p></div>';
 try{catchallEditor(await api("/api/catchall"))}catch(e){$("#ged").innerHTML=`<div class="panel"><div class="note bad" style="margin:0">${esc(e.message)}</div></div>`}
}
function catchallEditor(c){
 S.dirty=false;
 const pre=PRESETS.map((p,i)=>[p,i]).filter(([p])=>CATCH_PRESETS.includes(p.label));
 $("#ged").innerHTML=`<form class="panel" id="cform" autocomplete="off">
  <div class="ed-head">${ICON_BACK("groups","Grupper")}<h2>Standardregel</h2>${c.enabled?'<span class="badge ok">På</span>':'<span class="badge">Av</span>'}
   <span class="sp"></span><span class="dirty" id="dirty" hidden>Osparade ändringar</span></div>
  <p class="hint" style="margin:0 0 12px">Catch all för anrop som inga andra regler täcker. Byggs med FreeRADIUS-profilen <span class="mono">${esc(c.profile)}</span> och gruppen <span class="mono">${esc(c.group)}</span>.</p>
  <div class="note warn">Kräver <span class="mono">default_user_profile = "${esc(c.profile)}"</span> och <span class="mono">read_profiles = yes</span> i mods-available/sql, sedan omstart av FreeRADIUS. <button type="button" class="link" id="ccopy">Kopiera raden</button></div>
  <div class="fgrid">
   <div><label>Status</label><div class="seg" id="cstat"><button type="button" data-v="0" aria-pressed="${!c.enabled}">Av</button><button type="button" data-v="1" aria-pressed="${c.enabled}">På</button></div></div>
   <div><label>Ordning vid inloggning</label><ol class="flow"><li>Användarens egna attribut</li><li>Användarens grupper</li><li class="me">Standardregeln</li></ol></div>
  </div>
  <div class="sec"><h3>Vad ska regeln göra?</h3><div class="choices" id="cmode" style="margin-top:0">
   <label class="choice"><input type="radio" name="cm" value="accept-mab"${c.mode==="accept-mab"?" checked":""}><span><b>Släpp in okända MAB-klienter</b><span class="hint">Enheter som inte finns i databasen och autentiseras med MAB (Service-Type = Call-Check) godkänns och får svarsattributen nedan, till exempel ett gäst- eller karantän-VLAN. 802.1X-inloggningar och spärrade användare påverkas inte.</span></span></label>
   <label class="choice"><input type="radio" name="cm" value="attrs"${c.mode==="attrs"?" checked":""}><span><b>Endast standardattribut</b><span class="hint">Ingen släpps in som annars nekas. Svarsattributen nedan läggs till för alla godkända användare som inte redan har dem, till exempel Acct-Interim-Interval eller Session-Timeout.</span></span></label>
  </div></div>
  <div class="sec"><h3>Snabbval</h3><div class="presets" id="cpresets">${pre.map(([p,i])=>`<button type="button" class="btn" data-p="${i}">${ICON.plus} ${esc(p.label)}</button>`).join("")}</div></div>
  <div class="sec"><h3>Svarsattribut <span class="badge">radgroupreply</span></h3>
   <p class="hint" style="margin:-4px 0 10px">Använd <span class="mono">=</span> så att användarens och gruppernas egna värden vinner. <span class="mono">:=</span> skriver över dem.</p>
   ${attrBlock("creply",c.reply,CFG.replyOps,"=")}</div>
  <div class="sec"><h3>Extra villkor <span class="badge">radgroupcheck</span></h3>
   <p class="hint" style="margin:-4px 0 10px">Valfritt. Regeln gäller bara när alla villkor stämmer, till exempel <span class="mono">NAS-IP-Address == 10.0.0.2</span> eller <span class="mono">Called-Station-Id =~ Gast</span>.</p>
   ${attrBlock("ccheck",c.check,CFG.checkOps,"==")}</div>
  <p class="err" id="cerr"></p>
  <div class="acts"><button class="btn pri" id="csave">Spara standardregel</button></div></form>`;
 const f=$("#cform");wireAttrs(f);f.addEventListener("input",markDirty);f.addEventListener("change",markDirty);
 $("#cstat").onclick=e=>{const b=e.target.closest("button");if(!b)return;$$("#cstat button").forEach(x=>x.setAttribute("aria-pressed",x===b));markDirty()};
 $("#ccopy").onclick=()=>copyText(`default_user_profile = "${c.profile}"\nread_profiles = yes`,"Raderna kopierades.");
 $("#cpresets").onclick=e=>{const b=e.target.closest("[data-p]");if(b)applyPreset("c",PRESETS[+b.dataset.p],true)};
 f.onsubmit=async e=>{e.preventDefault();$("#cerr").textContent="";
  const body={enabled:$("#cstat [aria-pressed=true]").dataset.v==="1",mode:f.querySelector("[name=cm]:checked").value,check:readRows("ccheck"),reply:readRows("creply")};
  if(body.enabled&&body.mode==="accept-mab"&&!body.reply.length&&!(await confirmBox("Inga svarsattribut","Okända MAB-klienter släpps då in utan VLAN eller andra begränsningar, alltså i switchportens standard-VLAN. Vill du spara ändå?",{ok:"Spara ändå"})))return;
  const b=$("#csave");b.disabled=true;
  try{const r=await api("/api/catchall/save",body);S.dirty=false;await refreshLists();
   toast(body.enabled?"Standardregeln är på."+(r.fixed?` ${r.fixed} spärrade användare skyddades med Fall-Through.`:""):"Standardregeln är avstängd.");loadCatchall();renderGroupList()}
  catch(x){$("#cerr").textContent=x.message}finally{b.disabled=false}};
}

/* ── Database ── */
function copyText(t,msg){(navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject()).then(()=>toast(msg),()=>toast("Kunde inte kopiera. Markera texten och kopiera manuellt.",true))}
const OPT_GROUPS=[
 ["Databas",[["db","sel","Databastyp",[["mysql","MySQL / MariaDB"],["postgresql","PostgreSQL"],["sqlite","SQLite"]]],
  ["os","sel","Operativsystem",[["debian","Debian / Ubuntu"],["rhel","RHEL / Rocky / Alma"]]],
  ["create","chk","Skapa databas och databasanvändare","lösenord från DB_PASSWORD"],
  ["acct","chk","Accounting och sessioner","radacct"],
  ["postauth","chk","Logg över inloggningar","radpostauth"],
  ["nasdb","chk","NAS-klienter i databasen","annars clients.conf"],
  ["userinfo","chk","Användarinformation","namn, e-post, avdelning i panelen"],
  ["nopass","chk","Spara inte lösenord i loggen","radpostauth"],
  ["cleanup","chk","Rensa gammal historik","dagligt jobb"],
  ["keepdays","txt","Spara historik i antal dagar"],
  ["sample","chk","Testdata","användaren test, NAS 127.0.0.1"],
  ["drop","chk","Ta bort befintliga tabeller först","",1]]],
 ["Autentisering",[["eaptls","chk","EAP-TLS","klientcertifikat"],
  ["peap","chk","PEAP / TTLS","lösenord i krypterad tunnel"],
  ["crl","chk","Kontrollera återkallade certifikat","CRL, kräver EAP-TLS"],
  ["catchall","chk","Standardregel","catch all"],
  ["simul","chk","Max samtidiga sessioner","Simultaneous-Use"],
  ["tls13","chk","Tillåt TLS 1.3","kräver FreeRADIUS 3.2"]]],
 ["Nätverk",[["vendor","sel","Switchar och accesspunkter",[["cisco","Cisco"],["unifi","UniFi"],["both","Cisco och UniFi"]]],
  ["radip","txt","RADIUS-serverns IP-adress"],
  ["macnorm","chk","Normalisera MAC-adresser","AA-BB-CC-DD-EE-FF"],
  ["coa","chk","Avautentisering","CoA, kräver accounting"],
  ["nasid","chk","NAS-Identifier i radacct","krävs av UniFi"]]],
 ["Panelen",[["service","chk","Kör panelen som systemd-tjänst"],["https","chk","HTTPS med nginx"]]]];
function optHtml([k,type,label,extra,danger]){
 const v=S.dbo[k];
 if(type==="sel")return `<label class="optl">${esc(label)}<select data-o="${k}">${extra.map(([a,b])=>`<option value="${a}"${a===v?" selected":""}>${esc(b)}</option>`).join("")}</select></label>`;
 if(type==="txt")return `<label class="optl" data-ol="${k}">${esc(label)}<input data-o="${k}" class="mono" value="${esc(v)}" inputmode="decimal" autocomplete="off"></label>`;
 return `<label class="check opt" data-ol="${k}"><input type="checkbox" data-o="${k}"${+v?" checked":""}><span>${esc(label)}${extra?` <span class="muted">${esc(extra)}</span>`:""}${danger?' <span class="badge bad">raderar data</span>':""}</span></label>`;
}
function optDeps(){
 const o=S.dbo,dis={create:o.db==="sqlite",crl:!+o.eaptls,coa:!+o.acct,nasid:!+o.acct||!+o.coa,simul:!+o.acct,
  nopass:!+o.postauth,cleanup:!+o.acct&&!+o.postauth,keepdays:!+o.cleanup||(!+o.acct&&!+o.postauth),tls13:!+o.eaptls&&!+o.peap};
 $$("#dbopts [data-ol]").forEach(l=>{const d=!!dis[l.dataset.ol];l.classList.toggle("dis",d);l.querySelector("input").disabled=d});
 $$("#dbopts .optl.dis").forEach(l=>l.style.opacity=.45);$$("#dbopts .optl:not(.dis)").forEach(l=>l.style.opacity="");
}
const optQuery=()=>new URLSearchParams(Object.fromEntries([...Object.entries(S.dbo).map(([k,v])=>[k,String(v)]),["lang",LANG]]));
async function vDatabase(){
 view('<p class="muted">Hämtar…</p>');
 let st;try{st=await api("/api/dbstatus")}catch(e){return errView(e)}
 let saved={};try{saved=JSON.parse(localStorage.getItem("rp-dbopts")||"{}")}catch(e){}
 S.dbo={...st.defaults,...Object.fromEntries(Object.entries(saved).filter(([k])=>k in st.defaults))};
 view(`<div class="panel" id="dbopts"><div class="ph">Vad ska installationen innehålla?<span class="sp"></span><button class="btn sm ghost" id="dbreset">Återställ val</button></div>
   <p class="hint" style="margin:-6px 0 4px">Valen styr SQL-filen, inställningarna för mods-available/sql och guiden nedan. De sparas i webbläsaren.</p>
   <div class="optgrid">${OPT_GROUPS.map(([t,items])=>`<fieldset class="optg"><legend>${esc(t)}</legend>${items.map(optHtml).join("")}</fieldset>`).join("")}</div></div>
  <div class="grid2 dbgrid" style="margin-top:18px">
   <div class="panel"><div class="ph">Filer för installationen<span class="sp"></span>
     <div class="seg" id="fseg"><button data-f="install" aria-pressed="${S.dbfile!=="sql"}">install.sh</button><button data-f="sql" aria-pressed="${S.dbfile==="sql"}">SQL-fil</button></div></div>
    <p class="hint" id="fhint" style="margin:-6px 0 0"></p>
    <div class="bar2"><button class="btn pri" id="sqdl">${ICON.dl} <span id="sqdlt">Ladda ner</span></button><button class="btn" id="sqcp">Kopiera</button><span class="sp"></span><span class="muted" id="sqinfo" style="font-size:12.5px"></span></div>
    <pre class="code" id="sqpre">Hämtar…</pre></div>
   <div class="panel"><h2>Nuvarande anslutning ${st.error?'<span class="badge bad">Fel</span>':'<span class="badge ok">Ansluten</span>'}</h2>
    ${st.error?`<div class="note bad">${esc(st.error)}</div>`:""}
    <dl class="kv"><dt>Typ</dt><dd>${esc(st.type)} <span class="muted">(${esc(st.driver)})</span></dd>${st.host?`<dt>Server</dt><dd class="mono">${esc(st.host)}:${esc(st.port)}</dd>`:""}
     <dt>Databas</dt><dd class="mono">${esc(st.name)}</dd>${st.user?`<dt>Användare</dt><dd class="mono">${esc(st.user)}</dd>`:""}
     <dt>NAS-Identifier</dt><dd>${st.nasidCol?'<span class="badge ok">kolumnen finns</span>':'<span class="badge">kolumnen saknas</span>'}</dd></dl>
    <table class="t"><thead><tr><th>Tabell</th><th>Namn</th><th class="num">Rader</th></tr></thead><tbody>
     ${st.tables.map(t=>`<tr><td>${esc(t.key)}</td><td class="mono">${esc(t.table)}</td><td class="num">${t.rows==null?'<span class="badge bad">saknas</span>':nf.format(t.rows)}</td></tr>`).join("")}</tbody></table></div>
  </div>
  <div id="guidebox"></div>`);
 optDeps();
 let tmr;
 const refresh=async()=>{
  try{localStorage.setItem("rp-dbopts",JSON.stringify(S.dbo))}catch(e){}
  const qs=optQuery(),seq=S.dboSeq=(S.dboSeq||0)+1;
  const txt=u=>fetch(u).then(async r=>({ok:r.ok,t:await r.text()})).catch(()=>({ok:false,t:'{"error":"Kunde inte nå servern."}'}));
  const [sq,ins,gd]=await Promise.all([txt("/api/schema?"+qs),txt("/api/install.sh?"+qs),api("/api/guide?"+qs).catch(e=>({error:e.message}))]);
  if(!$("#sqpre")||seq!==S.dboSeq)return;
  S.dbtexts={sql:sq,install:ins};showFile();
  const box=$("#guidebox");
  if(gd.error){box.innerHTML=`<div class="panel" style="margin-top:18px"><div class="note bad" style="margin:0">${esc(gd.error)}</div></div>`;return}
  const open=new Set($$("#guide details[open]").map(d=>d.dataset.id)),first=!$("#guide");
  box.innerHTML=guideHtml(gd,first?null:open);
  $$("#guide [data-cp]").forEach(b=>b.onclick=()=>copyText($("#"+b.dataset.cp).textContent,"Kopierat."));
  $("#gexp").onclick=()=>{const o=!$$("#guide details").every(d=>d.open);$$("#guide details").forEach(d=>d.open=o);$("#gexp").textContent=o?"Fäll ihop alla":"Visa alla"};
 };
 $("#dbopts").addEventListener("change",e=>{const el=e.target.closest("[data-o]");if(!el)return;
  S.dbo[el.dataset.o]=el.type==="checkbox"?(el.checked?1:0):el.value.trim();optDeps();refresh()});
 $("#dbopts").addEventListener("input",e=>{const el=e.target.closest("input[data-o]:not([type=checkbox])");if(!el)return;
  S.dbo[el.dataset.o]=el.value.trim();clearTimeout(tmr);tmr=setTimeout(refresh,500)});
 $("#dbreset").onclick=()=>{try{localStorage.removeItem("rp-dbopts")}catch(e){}vDatabase()};
 const showFile=()=>{const f=S.dbfile==="sql"?"sql":"install",x=(S.dbtexts||{})[f];
  $("#fhint").textContent=f==="sql"?"Skapar en tom databas med de valda tabellerna. Databasnamn, användare och tabellnamn hämtas från inställningarna överst i radius_panel.py."
   :`Installerar och konfigurerar FreeRADIUS, databasen${+S.dbo.service?" och panelen":""} på ${S.dbo.os==="rhel"?"RHEL/Rocky/Alma":"Debian/Ubuntu"}. Lägg radius_panel.py och mappen certs/ bredvid skriptet och kör sudo bash install.sh.`;
  $("#sqdlt").textContent=f==="sql"?"Ladda ner .sql":"Ladda ner install.sh";
  if(!x){$("#sqpre").textContent="Hämtar…";return}
  if(x.ok){$("#sqpre").textContent=x.t;$("#sqinfo").textContent=x.t.split("\n").length+" rader";$("#sqdl").disabled=false}
  else{let m=x.t;try{m=JSON.parse(x.t).error}catch(e){}$("#sqpre").textContent=m;$("#sqinfo").textContent="";$("#sqdl").disabled=true}};
 $("#fseg").onclick=e=>{const b=e.target.closest("button");if(!b)return;S.dbfile=b.dataset.f;$$("#fseg button").forEach(x=>x.setAttribute("aria-pressed",x===b));showFile()};
 $("#sqdl").onclick=()=>{const sqlf=S.dbfile==="sql",a=document.createElement("a");a.href=(sqlf?"/api/schema?":"/api/install.sh?")+optQuery()+"&download=1";
  a.download=sqlf?`radius_schema_${S.dbo.db}.sql`:"install.sh";document.body.append(a);a.click();a.remove()};
 $("#sqcp").onclick=()=>copyText($("#sqpre").textContent,S.dbfile==="sql"?"SQL-koden kopierades.":"Skriptet kopierades.");
 refresh();
}

function guideHtml(g,open){
 if(!g)return"";let n=0;
 return `<div class="panel" id="guide" style="margin-top:18px"><div class="ph">Guide: från noll till fungerande FreeRADIUS<span class="sp"></span><button class="btn sm" id="gexp">Visa alla</button></div>
  <p class="hint" style="margin:-6px 0 12px">Steg för FreeRADIUS 3.x efter valen ovan, med sökvägar från inställningarna överst i radius_panel.py
   (<span class="mono">${esc(g.paths.conf)}</span>). Ändra FR_CONF_DIR, EAP_* och EAP_SERVER_NAME där om dina filer ligger någon annanstans.</p>
  ${g.sections.map((s,i)=>`<details class="gsec" data-id="${esc(s.id)}"${(open?open.has(s.id):i===0)?" open":""}><summary>${esc(s.title)}</summary><div class="gbody">
   <p class="gintro">${esc(s.intro)}</p>
   ${s.blocks.map(b=>{const id="gc"+(n++);return `<div class="ph" style="margin:12px 0 0"><span class="glabel">${esc(b.label)}</span><span class="sp"></span><button class="btn sm" data-cp="${id}">Kopiera</button></div><pre class="code" id="${id}" style="margin-top:6px">${esc(b.code.replace(/^\n+/,""))}</pre>`}).join("")}
   ${s.notes&&s.notes.length?`<ul class="gnotes">${s.notes.map(x=>`<li>${esc(x)}</li>`).join("")}</ul>`:""}
  </div></details>`).join("")}</div>`;
}

/* ── Live updates ── */
let liveT;
function setLive(on){S.live=on;try{localStorage.setItem("rp-live",on?"1":"0")}catch(e){}
 $("#live").setAttribute("aria-pressed",on);$("#live").title=on?"Live-uppdatering på (var 20:e sekund). Klicka för att stänga av.":"Live-uppdatering av. Klicka för att slå på.";
 clearInterval(liveT);if(on)liveT=setInterval(liveTick,20000)}
async function liveTick(){
 if(document.hidden||$("#dlg").open||S.dirty||!$("#app")||$("#app").hidden)return;
 try{await refreshLists()}catch(e){return}
 frStatus();
 if(S.liveHook)try{S.liveHook()}catch(e){}
}
setInterval(()=>$$("[data-live]").forEach(e=>e.textContent=liveDur(e.dataset.live)),10000);
document.addEventListener("visibilitychange",()=>{if(!document.hidden&&S.live)liveTick()});

/* ── Tables as cards on mobile ── */
function labelTables(){$$("table.t:not([data-lab])").forEach(t=>{const hs=$$("thead th",t).map(th=>th.textContent.trim());if(!hs.length)return;t.dataset.lab="1";
 $$("tbody tr",t).forEach(tr=>[...tr.children].forEach((td,i)=>{if(hs[i])td.dataset.label=hs[i]}))})}
new MutationObserver(labelTables).observe(document.body,{childList:true,subtree:true});

/* ── Start ── */
async function boot(){
 const lb=$("#langbtn");lb.textContent=LANG==="sv"?"SV":"EN";
 lb.onclick=()=>{try{localStorage.setItem("rp-lang",LANG==="sv"?"en":"sv")}catch(e){}location.reload()};
 try{CFG=await api("/api/config")}catch(e){document.documentElement.classList.add("trready");document.body.innerHTML=`<p style="padding:30px">${LANG==="en"?"Could not reach the server":"Kunde inte nå servern"}: ${esc(e.message)}</p>`;return}
 startTranslator(CFG.i18n);
 if(CFG.auth&&!CFG.loggedIn)return showLogin();
 $("#login").hidden=true;$("#app").hidden=false;$("#logout").hidden=!CFG.auth;
 $("#dbinfo").textContent=`${CFG.db.type} · ${CFG.db.name}`;
 $("#attrList").innerHTML=ATTRS.map(a=>`<option value="${a}">`).join("");
 try{await refreshLists()}catch(e){toast(e.message,true)}
 $("#frbtn").hidden=!CFG.frRestart;$("#frbtn").onclick=()=>frDialog();frStatus();
 let lv=true;try{lv=localStorage.getItem("rp-live")!=="0"}catch(e){}setLive(lv);
 route();
}
boot();
</script>
</body></html>
"""


def main():
    if not ADMIN_PASSWORD and LISTEN_HOST not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("Set ADMIN_PASSWORD at the top of the file before the panel listens on anything other than 127.0.0.1.")
    init_sqlite()
    try:
        with Db() as db:
            db.val(f"SELECT COUNT(*) FROM {T['radcheck']}")
        print(f"Connected to the {DBT} database.")
    except Exception as e:
        print(f"WARNING: could not read {T['radcheck']} ({e}). Check the settings at the top of the file.")
    srv = http.server.ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), H)
    print(f"RADIUS-panel running on http://{LISTEN_HOST}:{LISTEN_PORT}  (Ctrl+C to quit)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")


if __name__ == "__main__":
    main()
