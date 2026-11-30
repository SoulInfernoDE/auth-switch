<h1 align="center">Auth-Switch</h1>

<p align="center">
  <img src="authswitch/icons/hicolor/scalable/apps/dev.authswitch.AuthSwitch.svg" width="128" alt="Auth-Switch-Logo">
</p>

<p align="center">
  Mit einem Klick zwischen Proxmox-VE-, Synology-DSM- und Docker-Hub-Konten wechseln.<br>
  <a href="README.md">English</a> · <b>Deutsch</b>
</p>

<p align="center">
  <img src="docs/screenshot.de.png" width="480" alt="Auth-Switch-Fenster">
</p>

Eine kleine GTK-App, die API-Tokens für Proxmox VE und Synology-DSM-Konten
sicher verwahrt und das aktive Konto pro Server wechselt – im Fenster, auf der Kommandozeile, für
andere Werkzeuge wie Terraform oder Ansible und für KI-Assistenten über den
mitgelieferten MCP-Server. Auth-Switch basiert auf
[Git-Switch](https://github.com/SoulInfernoDE/gitswitch).

## Funktionen

- Konten sind API-Tokens (`benutzer@realm!name`); mehrere pro Server, eines aktiv
- Auch Synology-DSM-Konten: ein DSM-Benutzer mit Passwort, Zwei-Faktor-Anmeldung
  nur einmal abgefragt, DSM-Version und Modell auf einen Blick und Werkzeuge
  für die DSM-Web-API im MCP-Server
- Docker-Hub-Konten mit einem Token, das ausschließlich lesen darf; jedes andere
  Token wird abgelehnt (siehe [Docker-Hub-Konten](#docker-hub-konten))
- Findet beim Hinzufügen eines Kontos Proxmox-VE-Server in deinen lokalen Netzen
- Zeigt pro Konto, ob das Token noch funktioniert, die Proxmox-VE-Version und
  wie lange das Token gültig ist – sein eigenes Ablaufdatum oder das seines
  Benutzers, je nachdem, was früher kommt – mit einer Warnung zwei Wochen
  vorher, und ob das Token eigene Rechte hat (Privilege Separation) oder die
  seines Benutzers
- Server mit selbstsigniertem Zertifikat – bei Proxmox VE der Standard – werden
  auf den Fingerabdruck festgelegt, den du einmal bestätigt hast
- Per Schalter festlegen, was ein Token darf – Gäste lesen, benutzen oder
  verwalten, Speicher, Konten, Netzwerke oder Knoten verwalten (Proxmox-VE-Rollen)
- Einem Token den Zugriff auf einzelne Gäste, Speicher oder Knoten über eine
  Liste neben den Konten verweigern; in derselben Liste Gäste starten,
  herunterfahren, neu starten oder stoppen und Dateien hinein- oder
  herauskopieren
- Prüft beim Hinzufügen das Abonnement und zeigt, ob der Server das
  Enterprise- oder das No-Subscription-Repository nutzt; ohne Abonnement kann
  es die Repositories umstellen und den Hinweis „No valid subscription“
  dauerhaft entfernen
- Zeigt ausstehende Updates pro Knoten, upgradet einen Knoten und stellt die
  Standardsprache der Weboberfläche ein
- Richtet SSH als root für dein eigenes Terminal ein und schaltet es ein und aus
- Ändert das Passwort eines Kontos in einer VM oder einem Container oder benennt
  es um, ohne dass der alte Name zurückbleibt
- Startet andere Werkzeuge mit dem aktiven Konto: `auth-switch exec -- terraform plan`;
  mit `--synology` bekommt ein Programm eine eigene DSM-Sitzung statt des Passworts
- MCP-Server mit Lese- und Schreibzugriff auf die Proxmox-VE-API
- Leak-Prüfung: findet Token-Geheimnisse, Serveradressen, deine echte
  E-Mail-Adresse und ähnliche private Daten, bevor sie veröffentlicht werden
- Sucht beim Start nach einer neueren Version
- Dezente Soundeffekte, Oberfläche auf Englisch und Deutsch

## Installation

Benötigt Python ≥ 3.10, GTK 4, libadwaita ≥ 1.4, libsecret und einen laufenden
Schlüsselbund (GNOME Keyring, KWallet o. Ä.).

**Debian / Ubuntu / Linux Mint** – das `.deb` von der
[Release-Seite](../../releases) herunterladen und installieren:

```bash
sudo apt install ./auth-switch_0.5.1_all.deb
```

**Andere Distributionen** – PyGObject, GTK 4, libadwaita und libsecret über den
Paketmanager installieren, dann:

```bash
pipx install --system-site-packages auth_switch-0.5.1-py3-none-any.whl
```

## Konto hinzufügen

1. In der Proxmox-VE-Weboberfläche **Rechenzentrum → Berechtigungen →
   API-Token** öffnen und ein Token anlegen. *Separierung der Privilegien* ist
   standardmäßig angehakt: Ein solches Token hat keine Rechte, bis du sie dem
   Token selbst erteilst. Für ein Verwaltungs-Token von `root@pam` – nötig für
   Berechtigungen, Repositories, Updates und Sprache – das Häkchen entfernen;
   für ein eingeschränktes Token es behalten und Rollen mit **Berechtigungen …**
   erteilen. Auth-Switch weist darauf hin, wenn ein neues Token gar keine Rechte
   hat.
2. In Auth-Switch **+** drücken. Auth-Switch durchsucht deine lokalen Netze
   nach Proxmox-VE-Servern und trägt die Adresse des ersten gefundenen ein;
   wähle einen anderen aus der Liste oder gib eine Adresse ein. Ein Punkt unter
   der Adresse zeigt schon beim Tippen, ob sie antwortet: grün für Proxmox VE
   (mit Knoten und Port), gelb für einen anderen Webserver, rot für keine
   Antwort. Ein bloßer Name wie `pve.example.com` bedeutet Port 8006; antwortet
   dort nichts, wird auch Port 443 versucht, auf dem ein Server hinter einem
   Reverse-Proxy antwortet, und dann dieser genommen. Eine Adresse mit
   `https://` ohne Port bedeutet wie im Browser Port 443. Dann Token-ID
   (`benutzer@realm!name`) und Geheimnis eingeben.
3. Vertraut dein System dem Zertifikat des Servers nicht, zeigt Auth-Switch
   dessen SHA-256-Fingerabdruck. Vergleiche ihn mit **Knoten → System →
   Zertifikate** oder `pvenode cert info` auf dem Server und bestätige nur,
   wenn er übereinstimmt.

## Synology-DSM-Konten

Beim Hinzufügen als Serverart **Synology DSM** wählen. DSM kennt keine
API-Tokens, ein Konto ist daher ein DSM-Benutzer mit seinem Passwort; am
sichersten ist ein eigener Benutzer für Auth-Switch mit nur den Rechten, die er
braucht. Die Suche findet DSM in deinen lokalen Netzen auf Port 5001, und der
Punkt unter der Adresse funktioniert wie bei Proxmox VE. Ein bloßer Name
bedeutet Port 5001, eine Adresse mit `https://` ohne Port bedeutet 443.

Bei Zwei-Faktor-Anmeldung fragt Auth-Switch einmal nach dem Code; DSM führt es
danach als vertrauenswürdiges Gerät (DSM: **Persönlich → Sicherheit →
Vertrauenswürdige Geräte**), spätere Anmeldungen brauchen keinen Code. Passwort
und Geräte-Token liegen ausschließlich im System-Schlüsselbund; Sitzungen
bleiben im Arbeitsspeicher und werden neu geöffnet, wenn DSM sie beendet. Das
selbstsignierte Zertifikat von DSM wird wie das von Proxmox VE festgelegt.
Jedes Konto zeigt DSM-Version und Modell; sein Menü öffnet die Weboberfläche,
nimmt ein neues Passwort entgegen oder entfernt das Konto – dabei verschwindet
auch das Geräte-Token.

## Docker-Hub-Konten

Ein persönliches Zugriffstoken von Docker Hub gilt für **alle** Repositories
seines Kontos, auch für private, und lässt sich nicht auf eines begrenzen.
Auth-Switch nimmt deshalb nur Tokens an, die ausschließlich lesen dürfen
(`Read-only` oder `Public Read-only`). Was auch schiefgeht: Mit ihnen lässt sich
auf Docker Hub nichts überschreiben, löschen oder öffentlich stellen.

Als Serverart **Docker Hub** wählen und Benutzername, Token, ein Image dieses
Kontos und auf Wunsch das Ablaufdatum eingeben. Vor dem Speichern und vor jeder
Benutzung fragt Auth-Switch den Anmeldedienst von Docker Hub (`auth.docker.io`),
was das Token mit diesem Image tun dürfte. Lautet die Antwort nicht „pull“ und
sonst nichts, wird das Token abgelehnt; Passwörter und andere Arten von Tokens
werden abgelehnt, bevor etwas gesendet wird. Das Image selbst, die Registry und
die Docker-Hub-API werden nicht angesprochen. Ist das Token `Public Read-only`,
ein öffentliches Image angeben.

Token und Image-Name liegen ausschließlich im System-Schlüsselbund. Ein Token
mit `Read-only` kann private Images trotzdem lesen; gib ihm daher eine kurze
Laufzeit und entferne es, wenn du es nicht mehr brauchst. Auth-Switch hat keine
Funktion, die auf Docker Hub etwas hochlädt, löscht oder ändert, weder im
Fenster noch im MCP-Server.

## Berechtigungen

**Berechtigungen …** im Menü eines Kontos zeigt Schalter für die eingebauten
Proxmox-VE-Rollen, zum Beispiel *Gäste benutzen* (PVEVMUser), *Gäste verwalten*
(PVEVMAdmin) oder *Konten verwalten* (PVEUserAdmin), und erteilt oder entzieht
sie dem Token für den ganzen Server (Pfad `/`). Rechte auf anderen Pfaden
bleiben unverändert. Zum Ändern braucht es ein Konto, das Berechtigungen ändern
darf, meist ein Token von `root@pam`; der Dialog nimmt dafür ein anderes Konto
desselben Servers und lässt dich eines auswählen. Ein Token ohne
Privilegientrennung hat immer alle Rechte seines Benutzers; darauf weist der
Dialog hin.

### Zugriff auf einzelne Gäste

Der Schloss-Knopf im Eintrag eines Kontos öffnet rechts im Fenster eine Liste
mit allen virtuellen Maschinen, Containern, Speichern und Knoten des Clusters.
Ausschalten verweigert dem Token den Zugriff darauf mit der Rolle *NoAccess*,
die weiter gefasste Rechte wie eine Rolle auf `/` übersteuert; Einschalten
entfernt diesen Eintrag wieder. Wie bei den Rollen geschieht das mit einem
anderen Konto des Servers, auswählbar unten in der Liste. Die Liste zeigt, ob
ein Gast läuft, und bleibt offen, während du mit ihr arbeitest – Dialoge
erscheinen darüber. Das Fenster wird um die Liste breiter und wieder schmaler,
wenn sie sich schließt: mit ihrem Schließen-Knopf, dem Schloss-Knopf, einem
Klick auf die Konten oder Escape.

Der MCP-Server hält sich zusätzlich selbst an diese Sperren: Er lehnt Aufrufe
ab, die einen gesperrten Gast, Speicher oder Knoten betreffen, und lässt sie in
Listen weg. Das wirkt auch bei einem Token ohne Privilegientrennung, das der
Server nicht einschränkt – aber nur für den MCP-Server, nicht für
`auth-switch exec` oder andere Werkzeuge. Für ein solches Token erteilt **Auf
dem Server durchsetzen** ihm *Administrator* auf `/` und schaltet danach die
Privilegientrennung ein: Es behält alle Rechte, und seine Sperren gelten für
jeden Zugriff. Ein Token, das sich selbst etwas gesperrt hat, darf dort keine
Rechte mehr ändern; zum Aufheben schaltet Auth-Switch die Privilegientrennung
kurz aus und wieder ein.

## Server ohne Abonnement

Nach dem Hinzufügen eines Kontos – und jederzeit über **Abonnement und
Repository …** in seinem Menü – zeigt Auth-Switch eine Checkliste für den
Server:

- **Abonnement** jedes Knotens.
- **Paket-Repositories:** Ohne Abonnement schaltet *Umstellen* über die
  Proxmox-VE-API die No-Subscription-Repositories ein (auch Ceph) und die
  Enterprise-Repositories ab – für `.list`-Dateien von PVE 8 wie
  `.sources`-Dateien von PVE 9.
- **Hinweis „No valid subscription“:** gelesen aus der Datei, die die
  Weboberfläche für alle ausliefert, daher zeigt die Checkliste den echten
  Zustand, auch nach Updates. Sie erkennt auch das verbreitete Rezept, das den
  Dialog auskommentiert und damit stillschweigend die Aktionen dahinter
  blockiert, etwa „Repository hinzufügen“.

Entfernen oder Reparieren ändert eine Datei auf dem Knoten und richtet einen
APT-Hook ein (`/usr/local/sbin/pve-subscription-notice-hook` und
`/etc/apt/apt.conf.d/99-pve-subscription-notice`), der die Änderung nach jedem
Update von `proxmox-widget-toolkit` beibehält. Er ändert nur die Abo-Prüfung,
sodass die Aktionen hinter dem Hinweis weiter funktionieren, und macht den
auskommentierten Dialog anderer Rezepte rückgängig; die zuletzt geänderte Datei
bleibt als `proxmoxlib.js.auth-switch.orig` erhalten. Weil das root braucht,
gibt es drei Wege, und der Dialog zeigt das Skript, bevor etwas läuft:

- **Mit Passwort ausführen:** Passwort von `root@pam` eingeben. Auth-Switch
  meldet sich einmal an, führt das Skript in der eigenen Root-Konsole des
  Knotens aus – der hinter Knoten → Shell – über die HTTPS-Verbindung, deren
  Zertifikat du bestätigt hast, und vergisst Passwort und Sitzung sofort. Bei
  Zwei-Faktor-Anmeldung fragt es nach dem Einmalcode. SSH ist nicht beteiligt.
- **Per SSH**, wenn SSH als root mit deinen Schlüsseln und bekanntem Host-Key
  bereits funktioniert.
- **Selbst erledigen:** kopiert einen einzeiligen Befehl und öffnet die
  Weboberfläche; anmelden, Shell des Knotens öffnen und einfügen. Die
  Checkliste merkt von selbst, wenn der Hinweis weg ist.

Zum Lesen braucht es das Recht `Sys.Audit` auf den Knoten, zum Umstellen der
Repositories `Sys.Modify`, meist mit einem Token von `root@pam`.

## Updates und Sprache

**Updates und Sprache …** im Menü eines Kontos zeigt Proxmox-VE-Version und
ausstehende Updates jedes Knotens und stellt die Standardsprache der
Weboberfläche für den ganzen Cluster ein – oder überlässt sie dem Browser.

**Upgraden** installiert alle ausstehenden Updates eines Knotens mit
`apt dist-upgrade`, wie der Upgrade-Knopf der Weboberfläche. Ein Klick genügt:
Funktioniert SSH als root – mit dem Schlüssel von **SSH für mein Terminal** oder
einem eigenen –, läuft das Upgrade sofort mit Fortschrittshinweis durch. Sonst
bietet es die Upgrade-Konsole der Weboberfläche an, die nach der Anmeldung jeden
Schritt zeigt, sowie die SSH-Einrichtung.

Ist ein neuerer Kernel installiert als der laufende, zeigt der Knoten
*Neustart ausstehend* und einen Knopf **Neu starten**, und nach einem Upgrade
fragt Auth-Switch sofort nach. Die Frage nennt die laufenden Gäste: Sie werden
vorher heruntergefahren, und die mit *Beim Booten starten* kommen von selbst
zurück. Danach wartet Auth-Switch und meldet, sobald der Knoten wieder
antwortet. Es bleibt
innerhalb der installierten Hauptversion; für die nächste verlinkt der Dialog
die offizielle Upgrade-Anleitung, weil ein Hauptversions-Upgrade Vorbereitung
braucht, die nicht unbeaufsichtigt laufen sollte.

Zum Lesen braucht es `Sys.Audit`, zum Ändern der Sprache und für die
Update-Suche `Sys.Modify`, meist mit einem Token von `root@pam`.

## SSH für dein eigenes Terminal

**SSH für mein Terminal …** im Menü eines Kontos richtet `ssh NAME` als root für
den Server ein, etwa um in einem Terminal zu arbeiten, das dir besser liegt als
die Web-Konsole. Auth-Switch erzeugt einen Schlüssel nur für diesen Server, lässt
root auf dem Server ihm über die Root-Konsole vertrauen (mit dem root-Passwort,
einmal verwendet) und übernimmt den SSH-Host-Key des Servers über die bereits
bestätigte HTTPS-Verbindung – kein blindes „yes“ für einen unbekannten Host. Es
ergänzt eine `Include`-Zeile oben in `~/.ssh/config`; die eigenen Einträge liegen
in `~/.ssh/auth-switch/`.

Der private Schlüssel liegt im System-Schlüsselbund. **Aus** löscht sofort die
Kopie, die ssh nutzt, und ihren Eintrag, sodass ssh sich damit nicht mehr
anmelden kann; Schlüsselbund und Server behalten den Schlüssel, daher geht
**An** wieder ohne Passwort. **Entfernen** trägt den Schlüssel vom Server aus und
löscht ihn aus dem Schlüsselbund. Ausschalten sperrt nie den Schlüsselbund
selbst.

Solange der Zugang an ist, kann sich jedes Programm unter deinem Benutzer –
auch ein KI-Assistent mit Shell-Zugriff – ohne Rückfrage als root anmelden; das
Fenster sagt das in einem hervorgehobenen Hinweis. Der MCP-Server hat kein Tool
dafür und erfährt nichts davon.

## Benutzerkonten in Gästen

Jede virtuelle Maschine und jeder Container in dieser Liste hat einen Knopf
**Benutzerkonten …**. Er listet die Konten, mit denen man sich anmeldet –
aktivierte lokale Benutzer unter Windows, root und reguläre Benutzer unter
Linux – und bietet:

- **Passwort ändern:** bei VMs über den eigenen Passwort-Aufruf des
  Gast-Agenten, bei Containern über `chpasswd` mit dem Passwort auf der
  Standardeingabe; es steht nie in einer Befehlszeile im Gast, und Auth-Switch
  speichert es nicht.
- **Umbenennen:** zeigt zuerst eine Vorschau und benennt das Konto dann sauber
  um. Unter Windows: Konto, Anzeigename (falls gesetzt), Profilordner samt
  Registry-Eintrag sowie den alten Profilpfad in den Registry-Dateien des
  Benutzers (`NTUSER.DAT`, `UsrClass.dat`) und in der System-Registry, in jeder
  Schreibweise (auch `\\?\Volume{…}\Users\…`, wie die Windows-Suche sie nutzt).
  Unter
  Linux: Konto, primäre Gruppe, Home-Verzeichnis, Anzeigename, Crontab,
  Postfach, untergeordnete IDs, sudo-Regeln (nur übernommen, wenn `visudo`
  sie akzeptiert), den alten Home-Pfad in den Einstellungsdateien des Kontos
  und die Sicherungen der Kontodateien. Danach nennt es jede Stelle, die das
  alte Konto noch nennt; Protokolldateien werden gezählt, aber nicht
  verändert. Das Konto muss abgemeldet sein; Programme, die nach dem Abmelden
  noch laufen, werden beendet.
- **Computername:** bei VMs zeigt der Dialog den Computernamen des Gastes und
  ob er dem VM-Namen entspricht; **VM-Namen übernehmen …** gibt ihm diesen
  Namen. Windows übernimmt ihn nach einem Neustart, den der Dialog gleich
  anbietet; Namen über 15 Zeichen werden für ältere Netzwerkdienste (NetBIOS)
  gekürzt. Unter Linux ändern sich Hostname und die Zeile `127.0.1.1` in
  `/etc/hosts` ohne Neustart. Container tragen ihren Namen immer, Proxmox VE
  setzt ihn.

VMs brauchen einen laufenden QEMU-Gast-Agenten. Container haben keinen; sie
werden mit `pct exec` über den Zugang von **SSH für mein Terminal** erreicht,
der dafür eingeschaltet sein muss.

## Ein/Aus und Dateien

Neben **Benutzerkonten …** hat jeder Gast in der Liste zwei weitere Knöpfe:

- **Starten, Herunterfahren …:** Ein ausgeschalteter Gast lässt sich starten,
  ein laufender herunterfahren oder neu starten – beides bittet das System im
  Gast darum – oder sofort stoppen wie bei einem Stromausfall. Die Liste
  zeigt danach den neuen Zustand.
- **Dateien übertragen …:** kopiert Dateien in einen Ordner des Gastes (auch
  mehrere auf einmal) oder eine Datei aus ihm an einen Ort deiner Wahl.
  Vorgeschlagen wird der Download-Ordner des ersten Kontos, mit dem man sich
  anmeldet. Hochgeladene Dateien gehören dem Besitzer des Zielordners.
  Container übertragen über **SSH für mein Terminal**; VMs gehen in Teilen zu
  45 KiB über den QEMU-Gast-Agenten, große Dateien dauern dort eine Weile.

## So werden Geheimnisse geschützt

- Ein Geheimnis liegt ausschließlich im System-Schlüsselbund – nie in einer
  Datei, einer Kommandozeile oder einem Log. Ohne Schlüsselbund wird das Konto
  nicht angelegt.
- Es wird nur an den eigenen Server gesendet, nur über HTTPS. Bei einem
  festgelegten Server wird das Zertifikat vor dem Senden mit dem bestätigten
  Fingerabdruck verglichen; ein geändertes Zertifikat stoppt die Anfrage.
- Weiterleitungen werden nicht verfolgt, und API-Endpunkte, die Tickets oder
  neue Zugangsdaten ausstellen, sind gesperrt.
- Fenster, Kommandozeile und MCP-Server zeigen nie ein Geheimnis.
  `auth-switch exec` gibt es nur an die Umgebung des gestarteten Programms
  weiter.

## Benutzung

```bash
auth-switch                        # Fenster öffnen
auth-switch list                   # Konten als JSON
auth-switch switch root@pam!ops    # Wechsel aus der Shell
auth-switch exec -- terraform plan # Werkzeug mit dem aktiven Konto starten
auth-switch exec --synology -- ./backup.py  # … mit dem aktiven DSM-Konto
auth-switch exec --docker-hub -- skopeo copy …  # … mit dem aktiven Docker-Hub-Konto
auth-switch leak-check             # prüfen, was der nächste Push veröffentlichen würde
```

`auth-switch exec` setzt die Variablen der gängigen Werkzeuge:
`PROXMOX_VE_ENDPOINT` und `PROXMOX_VE_API_TOKEN` (Terraform-Provider bpg),
`PM_API_URL`, `PM_API_TOKEN_ID` und `PM_API_TOKEN_SECRET` (Terraform-Provider
Telmate) sowie `PROXMOX_HOST`, `PROXMOX_PORT`, `PROXMOX_USER`,
`PROXMOX_TOKEN_ID` und `PROXMOX_TOKEN_SECRET` (Ansible). Diese Werkzeuge prüfen
das Zertifikat selbst; für sie empfiehlt sich daher ein Zertifikat, dem dein
System vertraut.

Mit `--synology` bekommt das Programm stattdessen das aktive Synology-DSM-Konto.
Auth-Switch meldet sich selbst an – bei Zwei-Faktor-Anmeldung über sein
Geräte-Token – und übergibt nur eine eigene Sitzung: `SYNOLOGY_URL` (auch als
`SYNOLOGY_HOST`, wie es der Terraform-Provider für Synology erwartet),
`SYNOLOGY_USER`, `SYNOLOGY_SID` und `SYNOLOGY_SYNOTOKEN`, das als Header
`X-SYNO-TOKEN` mitgeht. Bei einem festgelegten Zertifikat enthält
`SYNOLOGY_FINGERPRINT` seinen SHA-256-Fingerabdruck, damit das Programm es
prüfen kann. Endet das Programm, wird die Sitzung abgemeldet. Das Passwort
bleibt im Schlüsselbund; nur mit `--password` bekommt das Programm es als
`SYNOLOGY_PASSWORD`, für Werkzeuge, die sich selbst anmelden – bei
Zwei-Faktor-Anmeldung fragen diese meist trotzdem nach einem Code.

Mit `--docker-hub` findet das Programm eine Anmeldedatei des aktiven
Docker-Hub-Kontos dort vor, wo docker (`DOCKER_CONFIG`) sowie podman, buildah
und skopeo (`REGISTRY_AUTH_FILE`) sie suchen; `DOCKERHUB_USER` und
`DOCKERHUB_IMAGE` enthalten den Benutzernamen und das zum Prüfen angegebene
Image. Die Datei liegt im Arbeitsspeicher, in deinem Laufzeitverzeichnis, und
verschwindet, sobald das Programm endet.

## MCP-Server

Im Fenster **Eintrag kopieren** drücken und in die Konfiguration deines
MCP-Clients einfügen oder `auth-switch-mcp` als stdio-Server registrieren. Ist
Claude Code oder Claude Desktop installiert, zeigt das Fenster zusätzlich einen
Schalter **Claude-Code-Integration**, der den Server in beiden registriert und
wieder entfernt. Tools:

| Tool | Zweck |
| --- | --- |
| `list_proxmox_accounts` | Konten pro Server, das aktive, Token-Gültigkeit, Ablaufdatum und Privilege Separation, Version |
| `switch_proxmox_account` | Ein anderes Token aktivieren |
| `proxmox_api_get` | Aus der API lesen: Knoten, Gäste, Speicher, Tasks … |
| `proxmox_api_write` | Etwas ändern: Gäste starten/stoppen, Snapshots, Konfiguration … |
| `list_synology_accounts` | DSM-Konten pro NAS, das aktive, ob es sich anmelden kann, DSM-Version und Modell |
| `switch_synology_account` | Einen anderen DSM-Benutzer aktivieren |
| `synology_api_get` | Aus der DSM-Web-API lesen: System, Speicher, Freigaben, Pakete … (nur lesende Methoden) |
| `synology_api_write` | Über die DSM-Web-API etwas ändern: Pakete starten, Einstellungen ändern … |
| `list_dockerhub_accounts` | Docker-Hub-Konten, das aktive und das Ablaufdatum; Docker Hub wird nicht gefragt |
| `check_for_leaks` | Text, Dateien oder den nächsten Push auf private Daten prüfen |

Lesen und Schreiben sind getrennte Tools, damit sich Lesen dauerhaft erlauben
lässt, während Änderungen weiterhin nachfragen. Aufrufe laufen mit den
Berechtigungen des aktiven Tokens oder DSM-Benutzers; ein Konto mit wenigen
Rechten begrenzt also, was der Assistent tun kann. Die DSM-Werkzeuge nehmen eine
API, eine Methode und deren Version, wie DSM sie dokumentiert; Teile der
DSM-API, die Sitzungen, Passwörter oder zweite Faktoren herausgeben, sind
gesperrt.

## Leak-Prüfung

| Stufe | Was gefunden wird |
| --- | --- |
| `secret` | Die Geheimnisse deiner Tokens, deine DSM-Passwörter (ab 8 Zeichen) und Geräte-Tokens, andere Zugriffstokens, private Schlüssel, Hinweise auf deine Forgejo-Server außerhalb von Forgejo |
| `private` | Adressen deiner Proxmox-VE-Server und Synology-NAS, deine echte Git-E-Mail-Adresse, Pfade in deinem Home-Verzeichnis |
| `review` | Andere E-Mail-Adressen, der Rechnername, private Netzwerkadressen, interne Hostnamen |

Deine Forgejo-Server bleiben in Forgejo: Ihre Hostnamen und Adressen dürfen
nur in Inhalten für einen von ihnen stehen, nie auf GitHub, GitLab oder
anderswo, egal was in `leak_allow` steht. Auth-Switch liest sie aus
`forgejo_hosts` in seiner Konfiguration und aus den Forgejo-Konten von
Git-Switch, falls installiert. Eine Arbeitskopie, deren Push-Ziel einer von
ihnen ist, darf sie nennen; für Text oder Dateien gibst du das Ziel mit
`--destination` an (oder `destination` bei `check_for_leaks`).

`auth-switch leak-check` endet bei Funden mit Status 1 und eignet sich damit
als git-`pre-push`-Hook. Einträge unter `leak_allow` in
`~/.config/auth-switch/config.json` werden ignoriert. Begriffe, die nicht in
veröffentlichten Inhalten stehen sollen, lassen sich dort ebenfalls eintragen
und in genau einem Repository erlauben:

```json
"restricted": {
  "terms": ["Example Tool"],
  "files": ["EXAMPLE.md"],
  "repository": "git.example.com/you/notes"
}
```

Die Prüfung liest nur Text; was ein Screenshot zeigt, kann sie nicht erkennen.

## Updates

Fenster und MCP-Server fragen GitHub beim Start nach dem neuesten Release und
danach alle 30 Minuten, solange sie laufen, ohne ein Konto zu verwenden; GitHub
antwortet nur, ob sich seit dem letzten Mal etwas geändert hat. **Aktualisieren**
fragt sofort. Ein neueres Release erscheint als Banner im Fenster und als
Hinweis in den Antworten des MCP-Servers. Ist eine neuere Version schon
installiert, während das Fenster noch die alte ausführt, bietet das Banner
**Neu starten** an. Abschalten lässt sich die Prüfung mit **Beim Start nach
Updates suchen**. Installiert wird nichts automatisch.

## Entwicklung

Programmtexte liegen als gettext-Kataloge unter `authswitch/locale/`; Englisch
ist Ausgangssprache und Fallback.

```bash
/usr/bin/python3 -m unittest discover -s tests
packaging/update-translations.sh   # Programmtexte extrahieren, Kataloge aktualisieren und kompilieren
packaging/build-deb.sh
packaging/release.sh <notes file> [<forgejo host> <forgejo owner/repo>]   # bauen, auf GitHub veröffentlichen, auf den Spiegel kopieren
```

## Lizenz

MIT
