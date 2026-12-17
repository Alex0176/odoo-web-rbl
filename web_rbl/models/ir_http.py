# -*- coding: utf-8 -*-
# Copyright 2026 Biricon IT Services GmbH
# License AGPL-3.0 or later (http://www.gnu.org/licenses/agpl).
"""Erkennung und Abweisung, so früh wie möglich im Anfrageweg.

WARUM ``_match`` UND NICHT ``_pre_dispatch``
--------------------------------------------
``_pre_dispatch`` läuft erst, wenn die Wegfindung eine Route gefunden
hat. Sondierungen zielen aber auf Pfade, die es nicht gibt -- für die
wird ``_pre_dispatch`` nie aufgerufen. ``_match`` dagegen läuft bei
JEDER Anfrage (odoo/http.py:2285), vor der Auflösung.

WAS ES SPART
------------
Heute kostet eine Sonde auf ``/@fs/../../.env`` eine vollständige
Seitendarstellung: Odoo sucht die Fehlerseite, rendert sie, stolpert
beim Bauen der ``og:url`` über die Punkt-Segmente und rendert daraufhin
auch die Fehlerseite der Fehlerseite nicht. Zwei Stapelprotokolle je
Sonde. Gemessen: 28.401 solcher Fehler in siebzehn Tagen, dazu 9.467
Folgefehler beim Rendern.

Hier fällt die Antwort vor der Wegfindung -- ohne Vorlage, ohne
Datenbankzugriff über die Sperrprüfung hinaus, ohne Protokollzeile.
"""

import logging
import re
import secrets
import time

from datetime import datetime, timezone

from werkzeug.exceptions import Forbidden

from odoo import models
from odoo.http import request

_logger = logging.getLogger(__name__)

# Pfad -> (Seite vorhanden?, gueltig bis); je Datenbank und Pfad fuenf Minuten gemerkt
_SEITEN_CACHE = {}

# Muster, die eindeutig nach Sondierung aussehen. Bewusst eng gefasst:
# Ein falsch erkannter Besucher ist teurer als eine übersehene Sonde.
#
# WELCHE MUSTER NUR ZÄHLEN UND WELCHE SPERREN
# --------------------------------------------
# Nicht jedes Muster trägt dieselbe Beweislast. ``/.env`` oder
# ``/wp-admin`` ruft niemand versehentlich auf -- ``..`` im Pfad dagegen
# schon: Es genügt, dass ein fremder Webmaster ein Bild relativ falsch
# verlinkt (``/bilder/../logo.png``), und jeder Besucher SEINER Seite
# landet bei uns auf der Sperrliste. Ein Tippfehler, kein Angriff.
#
# Deshalb steht bei jedem Muster, ob es sperrt oder nur zählt, und die
# Vorgabe lässt sich je Muster über einen Systemparameter umstellen:
#
#     web_rbl.muster.traversal = zaehlen | sperren
#
# ``traversal_ziel`` ist die Ausnahme: Verzeichniswechsel ZUSAMMEN mit
# einer lohnenden Zieldatei. Diese Verbindung hat keine harmlose
# Lesart, und sie ist der Fall, der in unseren Protokollen tatsächlich
# vorkommt (``/@fs/../../.env``).
#
# DIE DRITTE STUFE: MELDEN
# -------------------------
# Zwischen "sperren" und "zaehlen" fehlte eine Aussage. Nicht jede
# Anfrage, die ins Leere läuft, ist ein Angriff -- manche sind ein
# DEFEKT, und zwar einer, den jemand beheben sollte.
#
# Gemessen über siebzehn Tage:
#     605  /cgi-bin/filemanager/qsyncPrepare.cgi
#     581  /cgi-bin/qsync/qsyncsrvPrepare.cgi
#     193  /cgi-bin/authLogin.cgi
#      65  /autodiscover/autodiscover.xml (alle Schreibweisen)
#
# Das sind keine Sondierungen. Das ist ein Qsync-Client, der seit
# Wochen glaubt, unsere Webseite sei sein NAS, und ein Outlook, das
# uns für seinen Exchange hält. Beides Fehlkonfigurationen bei einem
# Kunden oder bei uns -- beides behebbar, sobald man WEISS, welche
# Adresse es betrifft.
#
# "melden" verbucht solche Anfragen mit einem Befund und sperrt NIE.
# Ein defekter Sync-Client ist kein Angreifer; ihn auszusperren behebt
# nichts, sondern verbirgt nur den Defekt.
SPERREN, ZAEHLEN, MELDEN = "sperren", "zaehlen", "melden"

# Was der Befund dem Menschen sagt, der die Liste ansieht. Ohne diesen
# Satz ist ein Eintrag nur eine Adresse mit einem Pfad; mit ihm ist er
# ein Anruf beim Kunden.
BEFUND = {
    "qnap": "QNAP-NAS: Qsync-Client oder Anmeldung zeigt auf diese "
            "Webseite statt auf das NAS. Beim Anschlussinhaber die "
            "Serveradresse im Qsync-Client richtigstellen.",
    "autodiscover": "Outlook/Exchange-Autodiscover fragt diese Domain "
                    "ab. Entweder ein falsch eingerichtetes Postfach "
                    "oder ein fehlender Autodiscover-Eintrag im DNS.",
    "activesync": "ActiveSync-Gerät (Handy/Tablet) zeigt auf diese "
                  "Domain statt auf den Mailserver.",
    "webdav": "WebDAV-/CalDAV-/CardDAV-Client (Nextcloud, ownCloud, "
              "Kalender) zeigt auf diese Domain.",
    "synology": "Synology-NAS: DSM-Web-API zeigt auf diese Webseite "
                "statt auf das NAS.",
    "pflichtseite_fehlt": "Abruf einer Seite, die es auf diesem Server "
                          "nicht gibt und auf die nichts verweist -- "
                          "also geraten. ACHTUNG: Wird eine solche "
                          "Seite angelegt, muss "
                          "web_rbl.muster.pflichtseite_fehlt wieder "
                          "auf 'zaehlen' stehen, sonst sperrt man "
                          "Besucher von der eigenen neuen Seite aus.",
    "anmeldung": "Gescheiterte Anmeldungen. Odoos eigener Zaehler "
                 "liegt im Arbeitsspeicher und faellt bei jedem "
                 "Neustart auf null; dieser hier nicht. Nachsehen, ob "
                 "der Benutzername im Pfadvermerk nach einem Kollegen "
                 "oder nach einem Woerterbuch aussieht.",
    "anmeldung_bot": "Weitergeklopft, obwohl Odoo bereits "
                     "\"bitte kurz warten\" geantwortet hatte. Wer "
                     "diese Meldung liest, wartet -- wer sie nicht "
                     "liest, ist kein Mensch. Dieses Muster sperrt "
                     "sofort und kann keinen Kollegen treffen: Dafuer "
                     "braucht es erst zehn Fehlversuche UND danach "
                     "weitermachen.",
    "csrf": "Anmeldeversuch ohne gueltiges Sitzungsmerkmal. Ein "
            "Browser schickt es immer mit -- ein Skript, das direkt "
            "postet, nicht. Kommt so ein Versuch in Serie, ist es "
            "kein abgelaufenes Anmeldefenster.",
    "odoo_dbverwalter": "Abruf des Datenbankverwalters. Wer den sucht, "
                        "weiss, dass hier Odoo laeuft -- und sucht "
                        "das Hauptkennwort.",
    "scanner": "Am VERHALTEN erkannt, nicht an einem bekannten Pfad: "
               "viele Fehlschlaege in kurzer Zeit und dabei so gut wie "
               "keine erfolgreichen Seitenaufrufe. So werden auch "
               "Sondierungen gefunden, fuer die es kein Muster gibt -- "
               "und das sind die meisten.",
    "anmeldung_verdacht": "GELUNGENE Anmeldung von einer auffaelligen "
                          "Adresse. Das ist der schwerste Befund des "
                          "Moduls: Ein Fehlversuch sagt, dass jemand "
                          "raten wollte -- ein Erfolg sagt, dass jemand "
                          "nicht mehr raten muss. Entweder war der "
                          "berechtigte Benutzer unterwegs, oder die "
                          "Zugangsdaten sind abhandengekommen. Beim "
                          "Benutzer nachfragen, BEVOR etwas gesperrt "
                          "wird -- eine Sperre traefe sonst ihn.",
    "sql_injektion": "SQL-Einschleusung in der Abfragezeichenfolge. "
                     "Kein Mensch tippt 'UNION SELECT' oder "
                     "\"' OR 1=1\" in eine Suche -- ein Werkzeug wie "
                     "sqlmap tut es. Das Modul sieht nur GET-Parameter; "
                     "Einschleusungen im Anfragekoerper bleiben "
                     "unerkannt.",
    "befehl_abfrage": "Befehls- oder Vorlageneinschleusung in der "
                      "Abfragezeichenfolge (Shell-Verkettung, "
                      "${jndi:...}). Sucht eine Luecke, um Code "
                      "auszufuehren.",
    "dateizugriff_abfrage": "Dateipfade oder fremde Protokolle in der "
                            "Abfragezeichenfolge (../../etc/passwd, "
                            "file://, php://). Versuch, Dateien zu lesen "
                            "oder den Server zu Abrufen zu verleiten.",
    "skript_injektion": "Skript-Einschleusung (XSS) in der "
                        "Abfragezeichenfolge. Ein Besucher ohne "
                        "Schadabsicht hat kein <script> in der Adresse.",
    "konfigdatei": "Suche nach Konfigurationsdateien im Web-Wurzel- "
                   "oder Anwendungsverzeichnis (env.js, config.json, "
                   "/api/config). Teil einer Sammelwelle mit gemeinsamer "
                   "Wortliste.",
    "geheimnisdatei": "Suche nach Zugangsdaten und Schluesseln (Firebase, "
                      "Google-Dienstkonto, Terraform-Zustand, "
                      "Shell-Dateien). Wer das findet, hat die "
                      "Infrastruktur dahinter.",
    "systempfad": "Zugriff auf das Dateisystem des Servers (/@fs/, "
                  "/proc/self, Kubernetes-Dienstkonto).",
    "sicherung": "Suche nach Sicherungskopien von Code oder "
                 "Konfiguration (.php.bak, .env~, .sql).",
    "schnittstellensuche": "Suche nach Schnittstellenbeschreibungen oder "
                           "Verwaltungsoberflaechen fremder Software "
                           "(openapi.json, swagger, /console, actuator, "
                           "wp-json). Existiert bei Odoo nicht.",
    "cms_fremd": "Pfade fremder Redaktionssysteme (Joomla, Drupal, "
                 "TYPO3, Magento, OpenCart, PrestaShop). Eine Odoo-Seite "
                 "hat keinen davon -- wer sie abruft, sucht eine "
                 "verwundbare Erweiterung.",
    "cms_abfrage": "Joomla-Aufruf (option=com_...) in der "
                   "Abfragezeichenfolge. Odoo kennt diesen Parameter nicht.",
    "geraetesonde": "Sondierung nach Anmeldeseiten und Verwaltungsschnitt"
                    "stellen fremder Netzgeraete (Cisco ASA, F5, "
                    "Fortinet, Palo Alto, Citrix, Pulse). Ein Odoo-Server "
                    "ist keines davon.",
    "editor_konfig": "Suche nach Resten von Entwicklungswerkzeugen "
                     "(.vscode/sftp.json, .idea, .DS_Store, .htpasswd). "
                     "Dort liegen oft FTP-Zugangsdaten.",
    "nullbyte": "Ein NUL-Byte (%00) im Pfad. Kein Browser und keine "
                "Suchmaschine schickt das; es dient dazu, Dateiendungen "
                "abzuschneiden oder Pruefungen zu umgehen. Ohne diese "
                "Sperre fuehrte es in der Datenbankabfrage zu einem 500.",
    "php_pfadinfo": "Ein PHP-Skript mit angehaengtem Pfad "
                    "(/index.php/_environment). Das ist der Weg, ueber "
                    "den Frameworks wie Laravel oder ThinkPHP "
                    "angegriffen werden. Odoo hat kein PHP.",
    "diagnosedatei": "Abruf von phpinfo, keyfile.json oder _environment: "
                     "Dateien, die Zugangsdaten und Umgebung verraten, "
                     "wenn sie falsch abgelegt wurden.",
    "geraeteexploit": "Abruf von Pfaden aus Router-, Kamera- und "
                      "Modem-Schwachstellen (boaform, GponForm, ubnt, "
                      "luci) oder einer Shell-Datei. Odoo ist keines "
                      "dieser Geraete.",
    "verzeichnisraten": "Erraten eines Ordners, der bei uns nicht "
                        "existiert (/backup, /old, /new, /wordpress). "
                        "Zaehlt nur: Ein einzelner Treffer ist kein "
                        "Beweis, aber Teil der Vorgeschichte.",
    "wp_rest_abfrage": "WordPress-REST-Aufruf ueber ?rest_route=. Odoo hat "
                       "keine solche Schnittstelle: eine Suche nach "
                       "WordPress oder WooCommerce.",
    "formraten": "Abruf von /html_editor/shape mit Pfaddaten eines "
                 "SVG statt eines Dateinamens: Ein Crawler, der die "
                 "Zeichenkette aus einem Bild als Adresse liest. Das "
                 "endet im Kern in einem 500. Zaehlt nur.",
    "ausfuehrung": "Versuch, einen BEFEHL auszufuehren -- kein "
                   "Lesezugriff. Wer das probiert, will nicht sehen, "
                   "was da ist, sondern etwas tun. Der schwerste "
                   "Einzelbefund neben einem Koederanbiss.",
    "land": "Regel fuer das Herkunftsland. Eine Laenderregel ist eine "
            "grobe Klinge: Sie trifft alles aus diesem Land, auch "
            "eigene Leute auf Reisen -- und sie trifft einen Angreifer "
            "nicht, der sich fuer zwoelf Euro einen Server in Frankfurt "
            "mietet. Sie gehoert nur dort eingesetzt, wo es einen "
            "konkreten Anlass gibt.",
    "fremdliste": "Von einer FREMDEN Bedrohungsliste gemeldet -- "
                  "Tor-Ausgangsknoten, Spamhaus, FireHOL oder "
                  "blocklist.de. Das ist eine Behauptung Dritter ueber "
                  "Verkehr, den wir nie gesehen haben, kein eigener "
                  "Befund. Welche Quelle es ist, steht bei der Adresse.",
    "freiliste": "Diese Adresse steht auf der Freiliste und wird "
                 "deshalb nie gesperrt -- gemeldet schon. Nachsehen, "
                 "ob dort etwas klemmt oder ob der Freilisteneintrag "
                 "nicht mehr stimmt.",
    "pflichtseite": "Impressum, Kontakt oder Datenschutz in einer "
                    "Schreibweise, die es bei uns nicht gibt -- das "
                    "Muster eines Sammlers, der Pflichtangaben "
                    "durchprobiert. Siehe web_rbl.muster.pflichtseite.",
    "jndi": "Versuch einer JNDI-Einschleusung (Log4Shell). Erfasst "
            "wird nur der Pfad -- die uebliche Angriffsform ueber "
            "Kopfzeilen wie User-Agent sieht dieses Muster nicht.",
    "diagnosepfad": "Diagnose- oder Fehlersuch-Oberflaeche einer "
                    "fremden Werkzeugkette (Laravel, Django, Symfony, "
                    "Spring). Existiert bei uns nicht, verraet bei "
                    "anderer Software oft mehr als beabsichtigt.",
    "ki_schnittstelle": "Aufruf einer Schnittstelle, wie sie "
                        "KI-Werkzeuge anbieten (OpenAI-kompatible "
                        "API). Odoo liefert so etwas nicht -- die "
                        "Suche nach einer verwaisten Anbindung.",
    "falle": "Ein fuer Menschen unsichtbarer, mit rel=nofollow "
             "versehener Verweis wurde abgerufen. Keine Suchmaschine, "
             "die sich an die Regeln haelt, tut das -- ein Fehlalarm "
             "ist praktisch ausgeschlossen.",
}

MUSTER = (
    # Ein NUL-Byte hat keine harmlose Lesart (der Pfad ist hier schon
    # dekodiert, deshalb beide Schreibweisen).
    ("nullbyte", SPERREN, re.compile(r"\x00|%00", re.I)),
    ("traversal_ziel", SPERREN, re.compile(
        r"(\.\.(/|%2f|%252f|\\)+)[^?]*"
        r"(\.env|\.git|\.aws|\.ssh|passwd|shadow|id_rsa|"
        r"environ|config\.|credentials|\.pem)", re.I)),
    ("traversal", ZAEHLEN, re.compile(
        r"(\.\./|\.\.%2f|%2e%2e|%252e|\.\.\\)", re.I)),

    # ---- FEHLKONFIGURATIONEN -----------------------------------------
    #
    # Diese Muster stehen VOR ``php`` und ``konfig``, weil sonst
    # ``/remote.php/dav`` als PHP-Sonde gälte und ein Nextcloud-Client
    # gesperrt würde. Sie stehen HINTER ``traversal``, damit
    # ``/cgi-bin/../../.env`` die Sonde bleibt, die es ist -- der
    # Verzeichniswechsel wiegt schwerer als das Verzeichnis.
    #
    # Alle Muster nennen EXAKTE Dateinamen, nie nur ein Verzeichnis.
    # ``/cgi-bin/`` allein taugt nicht: Dort liegen gemessene 605
    # Qsync-Aufrufe neben 28 ``info.cgi`` und 27 ``printenv.pl``, und
    # die beiden letzten sind Sonden.
    # Bewusst BREITER gefasst als die vier gemessenen Dateinamen.
    #
    # Sobald ``.cgi`` wieder sperrt (siehe Muster ``cgi`` weiter
    # unten), entscheidet dieses Muster darueber, ob das NAS eines
    # Kunden gesperrt wird oder gemeldet. Genau daran ist am
    # 24.09.2026 eine IPsec-Gegenstelle gescheitert.
    #
    # Die vier Dateinamen sind das, was WIR gesehen haben -- ein
    # anderes QNAP-Modell oder eine andere Firmware ruft andere auf.
    # Deshalb gilt jeder ``.cgi``-Aufruf in einem QNAP-typischen
    # Verzeichnis als Fehlkonfiguration. Diese Verzeichnisse kommen in
    # Sondierungen nicht vor; die zielen auf /cgi-bin/ selbst
    # (printenv.pl, info.cgi, test-cgi).
    ("qnap", MELDEN, re.compile(
        r"/cgi-bin/("
        r"(filemanager|qsync|qpkg|mgmt|application|photo|music|video)/"
        r"[^/?]*\.cgi"
        r"|(authLogin|sysinfoReq|qsyncPrepare|qsyncsrvPrepare)\.cgi"
        r")", re.I)),
    ("autodiscover", MELDEN, re.compile(
        r"/autodiscover/autodiscover\.(xml|json)", re.I)),
    ("activesync", MELDEN, re.compile(
        r"/Microsoft-Server-ActiveSync", re.I)),
    ("webdav", MELDEN, re.compile(
        r"(/remote\.php/(dav|webdav)|/ocs/v[12]\.php|"
        r"/\.well-known/(caldav|carddav)|^/principals/)", re.I)),
    ("synology", MELDEN, re.compile(
        r"/(webapi/(auth|entry|query)\.cgi|webman/index\.cgi)", re.I)),
    # -------------------------------------------------------------------

    ("dotenv", SPERREN, re.compile(
        r"(^|/)\.env(\.|$|\?)|/\.env[a-z0-9._~-]*$", re.I)),
    ("vcs", SPERREN, re.compile(
        r"(^|/)\.(git|svn|hg)(/|$)", re.I)),
    ("wordpress", SPERREN, re.compile(
        r"(^|/)(wp-admin|wp-includes|wp-content|wp-login|xmlrpc\.php)", re.I)),
    # ``.cgi`` steht hier BEWUSST NICHT MEHR.
    #
    # Gemessen am 25.09.2026 ueber siebzehn Tage Echtverkehr:
    #     603  /cgi-bin/filemanager/qsyncPrepare.cgi
    #     578  /cgi-bin/qsync/qsyncsrvPrepare.cgi
    #     186  /cgi-bin/authLogin.cgi
    #       8  echte Sonden (webmin, dana-na)
    #
    # Die ersten drei sind die Web-API eines QNAP-NAS: Qsync-Client und
    # Anmeldung. Sie kamen von oesterreichischen Kundenadressen und aus
    # unserem eigenen Netz -- eine Adresse allein 962 mal. Ein
    # Sync-Client, dessen Ziel nicht mehr stimmt, klopft eben weiter.
    #
    # 1367 legitime Anfragen gegen acht echte Sonden: ``.cgi`` ist kein
    # Angriffsmerkmal, sondern ein Fehlalarmgenerator. Es hat am
    # 24.09.2026 einen Kunden gesperrt.
    ("php", SPERREN, re.compile(
        r"\.(php[0-9]?|phtml)($|\?)", re.I)),
    # ``.asp``, ``.aspx`` und ``.jsp`` sperren NICHT, sie zaehlen nur.
    #
    # Gemessen ueber siebzehn Tage: 48 Anfragen sehen nach alten Links
    # auf unsere EIGENEN Seiten aus (22x /SiteMap.aspx, 20x
    # /impressum.asp, 6x /index.aspx -- Reste einer frueheren
    # ASP-Fassung), gegen 25, die nach Sonden aussehen. Bei ``.php``
    # steht es 14.012 zu einer Handvoll; dort traegt die Endung, hier
    # nicht.
    #
    # Eine Sperre allein wegen einer Dateiendung trifft bei alten Links
    # auf die eigenen Seiten immer wieder Unbeteiligte.
    ("altendung", ZAEHLEN, re.compile(
        r"\.(asp|aspx|jsp|jspa)($|\?)", re.I)),
    # ``.cgi`` SPERRT WIEDER -- aber erst hier, nach den
    # Fehlkonfigurationen.
    #
    # Am 25.09.2026 frueh hatte ich ``.cgi`` ersatzlos gestrichen,
    # weil es eine IPsec-Gegenstelle gesperrt hatte. Das war die
    # richtige Sofortmassnahme und die falsche Dauerloesung: Odoo
    # liefert kein einziges CGI aus, also ist JEDER ``.cgi``-Aufruf
    # entweder eine Sondierung oder ein Geraet, das uns verwechselt.
    #
    # Die Unterscheidung leistet jetzt die Reihenfolge: Was nach QNAP
    # oder Synology aussieht, ist oben schon als "melden" abgefangen
    # und kommt hier gar nicht an. Was uebrig bleibt, ist
    # /cgi-bin/printenv.pl, /cgi-bin/info.cgi, /cgi-bin/test-cgi --
    # Sonden aus den Neunzigern, die bis heute jeder Scanner mitfuehrt.
    ("cgi", SPERREN, re.compile(
        r"\.(cgi|pl)($|\?|/)", re.I)),
    # ---- ERKUNDUNG EINER ODOO-INSTANZ -------------------------------
    #
    # Die Muster oben treffen jeden Server. Diese hier treffen nur
    # den, der WEISS, dass hier Odoo laeuft -- und das ist die
    # schaerfere Aussage.
    #
    # Gemessen am 25.09.2026 im Protokoll von siebzehn Tagen: Eine
    # Adresse fragte in sechs Minuten ``/web/database/list`` ab, holte
    # ``/api/v1/version`` und meldete sich danach 25 mal ueber
    # ``/xmlrpc/2/common`` an. Keine Streuung, sondern jemand mit
    # einem Plan. Auf keiner Liste stand sie.
    #
    # ``/web/database/manager`` liefert ausserdem 43 KB mit einem
    # Formularfeld ``master_pwd`` -- auch bei abgeschaltetem
    # Datenbankverwalter ("has been disabled by the administrator").
    # Das ist ein Fingerabdruck und ein billiges Verstaerkungsziel
    # zugleich.
    ("odoo_dbverwalter", SPERREN, re.compile(
        r"/web/database/(manager|selector|create|duplicate|drop|"
        r"backup|restore|change_password)", re.I)),
    # ``list`` nur ZAEHLEN: Der Endpunkt ist bei uns durch
    # ``list_db = False`` ohnehin gesperrt, und manche redlichen
    # Werkzeuge fragen ihn beim Verbinden. Was er verraet, verraet er
    # schon heute nicht.
    ("odoo_dbliste", ZAEHLEN, re.compile(
        r"/web/database/list($|\?)", re.I)),
    # Ein Versionsabruf ist fuer sich harmlos. Er steht hier, damit er
    # in der Liste auftaucht, wenn daneben etwas anderes passiert.
    ("odoo_fingerabdruck", ZAEHLEN, re.compile(
        r"^/api/v[0-9]+/|/web/webclient/version_info", re.I)),
    # -------------------------------------------------------------------

    # ---- GEHEIMNISSE, DIE ES AUF KEINEM WEBSERVER GEBEN DARF --------
    #
    # Diese Dateien enthalten Zugangsdaten zu FREMDEN Systemen:
    # Google-Dienstkonten, Firebase-Verwaltungsschluessel,
    # Cloud-Speicher, Paketverwaltungen. Wer sie findet, hat nicht
    # diese Webseite, sondern die Infrastruktur dahinter.
    #
    # Gemessen am 25.09.2026 ueber siebzehn Tage, je mit der Zahl der
    # VERSCHIEDENEN Adressen -- die zweite Zahl ist die wichtigere,
    # denn sie zeigt, dass es kein einzelner Scanner ist:
    #     454 /.git-credentials        von 92 Adressen
    #     411 /credentials.json        von 98
    #     388 /service-account.json    von 89
    #     383 /key.json                von 88
    #     383 /rclone.conf             von 64
    #     377 /firebase-adminsdk.json  von 88
    ("cloudschluessel", SPERREN, re.compile(
        r"(^|/)("
        r"credentials\.json|service[-_]account([-_][a-z0-9]+)?\.json|"
        r"key\.json|firebase[-_]adminsdk[^/]*\.json|"
        r"gcloud[^/]*\.json|client[-_]secret[^/]*\.json|"
        r"rclone\.conf|\.git-credentials|\.netrc|\.npmrc|\.pypirc|"
        r"secrets?\.(json|ya?ml|txt)|\.htpasswd"
        r")($|\?)", re.I)),

    # ---- BAUANWEISUNGEN UND IHRE GEHEIMNISSE ------------------------
    #
    # Ablaufdateien der Bausysteme. Sie gehoeren ins Quellverzeichnis,
    # nicht auf einen Webserver -- und sie nennen Registraturen,
    # Zielsysteme und oft genug Schluesselnamen.
    #     375 /.github/workflows/deploy.yml  von 77 Adressen
    #     362 /.gitlab-ci.yml                von 71
    ("bauanweisung", SPERREN, re.compile(
        # Zwei Gruppen mit UNTERSCHIEDLICHEM Abschluss. Verzeichnisse
        # duerfen einen Dateinamen hinter sich haben
        # (/.github/workflows/deploy.yml), Dateinamen nicht -- sonst
        # wuerde "Dockerfile" auch in "DockerfileLesen" treffen.
        r"(^|/)(\.github/|\.circleci/|\.gitea/workflows/)"
        r"|(^|/)(\.gitlab-ci\.ya?ml|\.travis\.ya?ml|Jenkinsfile|"
        r"docker-compose[^/]*\.ya?ml|Dockerfile)($|/|\?)", re.I)),

    # ---- GRAPHQL ----------------------------------------------------
    #
    # Odoo liefert kein GraphQL aus. Jede dieser Anfragen sucht eine
    # Schnittstelle, die es hier nicht gibt.
    #     590 /graphql      von 70 Adressen
    #     580 /api/graphql  von 64
    #     574 /v1/graphql   von 63
    ("graphql", SPERREN, re.compile(
        r"(^|/)(graphql|graphiql|altair)($|/|\?)", re.I)),

    # ---- DIE NEUE GENERATION ----------------------------------------
    #
    # Ziele, die es vor zwei Jahren noch nicht gab: Schnittstellen von
    # KI-Werkzeugen und Aufgabenwarteschlangen. ``/api/fs/exec`` ist
    # kein Lesezugriff, sondern ein Ausfuehrungsversuch.
    #     441 /__vite_rsc_findSourceMapURL  von 36 Adressen
    #     381 /mcp                          von 60
    #     370 /api/inngest, 369 /inngest
    #     369 /api/fs/exec                  von 54
    # AUSFUEHRUNG IST ETWAS ANDERES ALS LESEN.
    #
    # ``/api/fs/exec`` fragt keine Datei ab, sondern versucht, einen
    # Befehl auszufuehren. Dasselbe gilt fuer die ueblichen
    # Schnittstellen zum Anstossen von Auftraegen. Wer das probiert,
    # will nicht sehen, was da ist -- er will etwas tun.
    #
    # Gemessen: 369 Aufrufe von /api/fs/exec von 54 verschiedenen
    # Adressen in siebzehn Tagen.
    ("ausfuehrung", SPERREN, re.compile(
        r"(^|/)(api/fs/(exec|write)|api/exec|api/run|api/eval|"
        r"api/shell|actuator/env|actuator/gateway|"
        # Gemessen in den Sammelwellen: Code-Ausfuehrung und
        # Dokumentenlesen bei KI-Werkzeugketten (Langflow, Feast).
        r"exec-py|read-document|run[-_]python|run[-_]code|langflow|"
        r"api/v1/validate/code|"
        # Kanarienpfad aus einer Sondierungswelle: nur ein Scanner
        # kennt ihn.
        r"z9x8c7v6b5[a-z0-9-]*)($|/|\?)", re.I)),
    ("werkzeugkette", SPERREN, re.compile(
        r"(^|/)("
        r"mcp|api/fs/read|api/inngest|inngest|"
        r"__vite_[a-z_]+|"
        r"api/templates/preview"
        r")($|/|\?)"
        # Diese drei haben einen Dateinamen HINTER dem Verzeichnis
        # (/api/designer/v1/file-content). Mit dem Abschluss oben
        # trafen sie nie -- gemessen: 78 Abrufe von 34 Adressen blieben
        # unbeanstandet.
        r"|(^|/)(\.vite/|api/designer/v[0-9]+/|_astro/)"
        r"|\.astro\.mjs\.map($|\?)", re.I)),

    ("dbtool", SPERREN, re.compile(
        r"(^|/)(phpmyadmin|pma|adminer|mysqladmin)(/|$)", re.I)),
    ("shell", SPERREN, re.compile(
        r"(^|/)(shell|cmd|backdoor|c99|r57)\.", re.I)),
    ("konfig", SPERREN, re.compile(
        r"(^|/)(config\.(json|yml|yaml|ini|bak)|\.aws/|\.ssh/|id_rsa)", re.I)),

    # JNDI-Einschleusung (Log4Shell, CVE-2021-44228). Jahre nach der
    # Veroeffentlichung wird immer noch flaechendeckend danach gesucht --
    # kein legitimer Aufruf enthaelt das je. Erfasst wird nur der PFAD;
    # die uebliche Angriffsform ueber Kopfzeilen (User-Agent, Referer)
    # sieht dieses Muster NICHT, weil web_rbl nur gegen den Pfad prueft.
    ("jndi", SPERREN, re.compile(
        r"\$\{(jndi:|\$\{::-|lower:j|upper:j)", re.I)),

    # Diagnose- und Fehlersuch-Oberflaechen fremder Werkzeugketten.
    # Sie liefern auf einer Odoo-Seite nie eine Antwort, verraten aber
    # bei anderer Software oft mehr als beabsichtigt -- ``heapdump``
    # etwa einen Speicherauszug mit allem, was gerade im Programm liegt.
    ("diagnosepfad", SPERREN, re.compile(
        r"(^|/)(_profiler|__debug__|telescope|_ignition|"
        r"actuator/(heapdump|beans|mappings|threaddump))($|/|\?)", re.I)),

    # Schnittstellen, wie sie KI-Werkzeuge (OpenAI-kompatible APIs)
    # anbieten. Odoo liefert so etwas nicht -- ein Treffer ist die
    # Suche nach einer verwaisten, oft unbewachten KI-Anbindung.
    ("ki_schnittstelle", SPERREN, re.compile(
        r"(^|/)v1/(chat/completions|embeddings|models)($|/|\?)", re.I)),

    # ---- DIE SAMMELWELLEN VOM 30.09.2026 ----------------------------
    #
    # Die Protokolle zeigen Wellen, in denen 30 bis 40 VERSCHIEDENE
    # Adressen je dieselben 100 Pfade durchprobieren -- ein Botnetz mit
    # einer gemeinsamen Wortliste. Jeder dieser Pfade existiert auf
    # keiner Odoo-Seite. Die folgenden Muster nennen nur Namen, die es
    # bei uns nie gibt; Namen, die eine Webseite haben kann (/health,
    # /docs, /manifest.json, /sw.js, /sitemap_index.xml), stehen bewusst
    # NICHT drin -- die holen auch Suchmaschinen und Werkzeuge.
    #
    # Konfigurationsdateien im Wurzelverzeichnis oder unter den ueblichen
    # Anwendungsverzeichnissen. Verankert mit ``^``, weil Odoo unter
    # /<modul>/static/... durchaus eine ``config.js`` ausliefern kann.
    ("konfigdatei", SPERREN, re.compile(
        r"^/((config|public|app|api|core|backend|instance|static|assets|"
        r"dist|src|settings)/)?"
        r"(env|config|configuration|settings|environment|constants|"
        r"credentials|runtime-config|app-config|__env|push_config|"
        r"secrets?)\.(js|json|py|env|ya?ml|toml|ini|cfg|conf)($|\?)"
        r"|^(/[a-z0-9_-]{2,20})?/api/(config|settings|env|account|4/config|"
        r"console/[a-z_]+|session/properties|setup/validate)($|/|\?)"
        r"|^/(v1/onboarding/config|__/firebase/|__api__/|api/sonicos/)",
        re.I)),
    # Zugangsdaten und Schluessel fremder Systeme, Shell-Dateien,
    # Zustandsdateien der Infrastruktur.
    ("geheimnisdatei", SPERREN, re.compile(
        r"(^|/)("
        r"service[-_]?account[^/]*\.json|firebase[-_a-z]*\.json|"
        r"google[-_](service[-_]account|credentials|services)[^/]*\.json|"
        r"gcp[-_a-z]*\.json|gc-service\.json|sa\.json|"
        r"(server|private|privkey|id_rsa|key)\.(pem|key)|"
        r"(server|private|privkey)[^/]*\.(pem|key)|"
        r"\.(bash_history|bashrc|bash_profile|zshrc|profile|dockerenv|"
        r"kube|docker|streamlit|npmrc)|"
        r"terraform\.(tfstate|tfvars)[^/]*|serverless\.ya?ml|values\.ya?ml|"
        r"secrets?\.(env|toml|json|ya?ml)"
        r")($|/|\?)", re.I)),
    # Dateisystem des Servers: Vite-Dateizugriff, Prozessdaten, die
    # Schluessel des Kubernetes-Dienstkontos.
    ("systempfad", SPERREN, re.compile(
        r"(^|/)(@fs|@id|proc/(self|[0-9]+)|var/run/secrets)(/|$)"
        r"|^/(etc/(passwd|shadow|hosts|group)|root/|home/[^/]+/\.ssh)",
        re.I)),
    # Sicherungskopien: ``wp-config.php.bak``, ``index.php~``.
    ("sicherung", SPERREN, re.compile(
        r"\.(php[0-9]?|inc|env|ini|conf|cfg|config|ya?ml|json|py|js|sql)"
        r"[._~]?(bak|old|orig|save|swp|backup|dist|sample|copy|\d{1,2})"
        r"($|\?)"
        r"|\.(bak|orig|swp|sql|sqlite3?|dump)($|\?)"
        r"|[a-z0-9]~($|\?)", re.I)),
    # Suche nach Schnittstellenbeschreibungen, Verwaltungsoberflaechen
    # und Diagnoseseiten anderer Software.
    ("schnittstellensuche", SPERREN, re.compile(
        r"^/(api/)?(openapi(\.json|\.ya?ml)|"
        r"swagger([-_.][a-z]+)*(\.json|\.ya?ml|/|$)|api-docs|redoc)($|\?)"
        r"|^/v[0-9]/api-docs($|\?)"
        r"|^/(console|userfiles|wp-json|wp-cron|wp-config)($|/|\?)"
        r"|^/(actuator|debug/(vars|pprof)|_debugbar|server-status|"
        r"server-info|manage/(env|health|info|beans))($|/|\?)"
        r"|(^|/)(elmah|trace)\.axd($|\?)", re.I)),

    # ---- FREMDE REDAKTIONSSYSTEME, GERAETE, EDITORRESTE ---------------
    #
    # Gemessen an 470 749 Abrufen aus 14 Tagen: kein einziger Treffer
    # auf eine Seite, die es bei uns gibt. Diese Sonden kommen einzeln
    # von wechselnden Adressen -- die Verhaltenserkennung (20 Fehler in
    # 300 s) sieht sie nie, nur das Pfadmuster faengt sie beim ersten
    # Abruf. Verankert mit ``^``, damit ein Odoo-Modul unter
    # /<modul>/static/... nicht getroffen wird. ``/modules/`` und
    # ``/plugins/`` allein stehen bewusst NICHT drin.
    ("cms_fremd", SPERREN, re.compile(
        r"^/(administrator(/|$)|media/system/js/|components/com_[a-z0-9_]+|"
        r"plugins/(system|content|editors)/[a-z0-9_]+/|"
        r"sites/(default|all)/|core/(misc|install\.php)|"
        r"catalog/view/theme/|skin/(frontend|adminhtml)/|downloader(/|$)|"
        r"typo3(conf|temp)?(/|$)|fileadmin/|smiley/1\.gif$|misc/drupal\.js|"
        r"CHANGELOG\.txt$|"
        r"modules/[a-z0-9_.-]+/(upload|uploads|slides|ajax|file_uploads|"
        r"lang|js|views|controllers)(/|$))", re.I)),
    ("geraetesonde", SPERREN, re.compile(
        r"^(/\+CSCO[A-Z]\+/|/my\.policy$|/HNAP1/?$|/api/v1/vpnportal/|"
        r"/enhancecp|/dana-na/|/remote/(login|logincheck)|"
        r"/global-protect/|/vpn/index\.html|/mgmt/tm/|/sig1\.htm$)",
        re.I)),
    ("editor_konfig", SPERREN, re.compile(
        r"(^|/)(\.vscode/|\.idea/|sftp-config\.json$|sftp\.json$|"
        r"\.ftpconfig$|\.DS_Store$|\.npmrc$|\.htpasswd$|"
        r"\.bash_history$)", re.I)),

    # ---- ERGAENZUNG 05.12.2026 (Sicherheitsrunde ueber alle Instanzen) ----
    #
    # Gemessen ueber sieben Tage auf allen Odoo-19-Instanzen: Diese
    # Muster liefen bisher durch (404 oder 500, nie 403). Jedes ist so
    # gewaehlt, dass es keine harmlose Lesart hat; die Namen der
    # Pfade stammen aus echten Anfragen.
    ("php_pfadinfo", SPERREN, re.compile(
        r"\.php[0-9]?/", re.I)),
    ("diagnosedatei", SPERREN, re.compile(
        r"(^|/)(phpinfo|php_info|keyfile\.json|_environment)($|/|\?)", re.I)),
    ("geraeteexploit", SPERREN, re.compile(
        r"(^|/)(boaform|gponform|ubnt|picsdesc\.xml|nmaplowercheck[0-9]*|"
        r"hedwig\.cgi|cgi-bin/luci)($|/|\?)"
        r"|(^|/)(usr/)?s?bin/(ba|z|da)?sh($|\?)", re.I)),
    # Zaehlen, nicht sperren: Ein Ordnername wie /new oder /old kann
    # auch ein Tippfehler oder ein alter Link sein.
    ("verzeichnisraten", ZAEHLEN, re.compile(
        r"^/(backup|backups|bak|bk|old|oldsite|new|wordpress|wp1|wp2|"
        r"temp|tmp|www|public_html)(/|$)", re.I)),
    ("formraten", ZAEHLEN, re.compile(
        r"^/html_editor/shape/[^?]*/[MmLlCcHhVvSsQqTtAa]-?[0-9]", re.I)),
)

# ---- DIE ABFRAGEZEICHENFOLGE --------------------------------------------
#
# Die Muster oben sehen nur den PFAD. Eine SQL-Einschleusung steht aber
# fast nie im Pfad, sondern dahinter: ``/shop?search=' UNION SELECT ...``.
# Diese Muster werden gegen die zweifach URL-dekodierte Abfrage
# gehalten.
#
# Bewusst STRUKTUR und nicht Stichwort: Wer im Shop nach "select" oder
# "union" sucht, ist kein Angreifer. ``union select`` hintereinander,
# ``' or 1=1``, ``sleep(5)`` oder ``information_schema`` haben dagegen
# keine harmlose Lesart.
_SQL = re.compile("|".join((
    r"\bunion\s{1,20}(all\s{1,20})?select\b",
    r"\bselect\b.{1,120}?\bfrom\b.{1,60}?"
    r"(information_schema|pg_catalog|pg_class|pg_user|pg_shadow|sysobjects|"
    r"sqlite_master|mysql\.user|\bdual\b|res_users|ir_config_parameter)",
    r"\b(information_schema|pg_catalog|pg_sleep|pg_read_file|pg_ls_dir|"
    r"sqlite_master|sysobjects|xp_cmdshell|load_file|extractvalue|"
    r"updatexml|group_concat|dbms_pipe|utl_inaddr)\b",
    r"\b(sleep|benchmark)\s{0,3}\(\s{0,3}\d",
    r"\bwaitfor\s{1,5}delay\b",
    r"['\")]\s{0,5}(or|and)\s{1,5}['\"(]?\w{1,20}['\")]?\s{0,5}"
    r"(=|like\b|<|>)\s{0,5}['\"(]?\w",
    r"['\"]\s{0,5}(or|and)\s{0,5}['\"]{1,2}\s{0,5}=",
    r"\b(or|and)\s{1,5}(?P<n>\d{1,6})\s{0,3}=\s{0,3}(?P=n)\b",
    r";\s{0,5}(drop|alter|truncate)\s{1,5}(table|database)\b",
    r";\s{0,5}(delete\s{1,5}from|insert\s{1,5}into|"
    r"update\s{1,5}\w{1,40}\s{1,5}set|shutdown\b|exec(ute)?\s)",
    r"\binto\s{1,5}(out|dump)file\b",
    r"@@(version|datadir|hostname)",
    r"\border\s{1,5}by\s{1,5}\d{1,3}\s{0,5}(--|#|/\*)",
    r"\bhaving\s{1,5}\d{1,3}\s{0,3}=\s{0,3}\d",
    r"['\"]\s{0,5}(--|#|/\*)\s{0,5}$",
    r"\b(cast|convert|char|chr|ascii|substring|substr|concat)\s{0,3}\("
    r".{0,60}?\bselect\b",
)), re.I | re.S)

_SKRIPT = re.compile("|".join((
    r"<\s{0,3}/?\s{0,3}(script|iframe|object|embed|svg)\b",
    r"<\s{0,3}(img|body|input|details|video|audio|marquee)\b"
    r"[^>]{0,200}\bon[a-z]{3,20}\s{0,3}=",
    r"javascript\s{0,3}:\s{0,3}"
    r"(alert|prompt|confirm|eval|document|window|fetch|top|self)\b",
    r"\bon(error|load|mouseover|mouseenter|focus|click|toggle|begin)"
    r"\s{0,3}=\s{0,3}[\"']?\s{0,3}"
    r"(alert|prompt|confirm|eval|document|window|fetch|top|self)\b",
    r"\bdocument\s{0,3}\.\s{0,3}(cookie|write|location)\b",
    r"String\.fromCharCode\s{0,3}\(",
)), re.I | re.S)

_DATEI = re.compile("|".join((
    r"(\.\.[/\\]){2,}",
    r"/etc/(passwd|shadow|hosts|group)\b",
    r"/proc/(self|\d+)/",
    r"/var/run/secrets",
    r"\bc:[/\\]windows",
    r"\b(win|boot)\.ini\b",
    r"\b(file|gopher|dict|ldaps?|phar|expect|jar)://",
    r"\bphp://(filter|input|stdin)",
)), re.I | re.S)

_BEFEHL = re.compile("|".join((
    r"\$\{\s{0,3}(jndi|env|sys|java|script|base64|lower|upper)\s{0,3}:",
    r"(?:;|\|\||\||&&|`|\$\()\s{0,3}"
    r"(cat|ls|id|whoami|wget|curl|bash|sh|nc|ncat|uname|ping|powershell|"
    r"cmd|python3?|perl|php)\b(?=[\s;|&)`]|$)",
)), re.I | re.S)

_JOOMLA = re.compile(r"(^|[?&])option=com_[a-z0-9_]+", re.I)

ABFRAGEMUSTER = (
    ("sql_injektion", SPERREN, _SQL),
    ("befehl_abfrage", SPERREN, _BEFEHL),
    ("dateizugriff_abfrage", SPERREN, _DATEI),
    ("skript_injektion", SPERREN, _SKRIPT),
    ("cms_abfrage", SPERREN, _JOOMLA),
    ("wp_rest_abfrage", SPERREN, re.compile(
        r"(^|&)rest_route=/?(wp|wc|oembed|jetpack|contact-form-7)/", re.I)),
)


class IrHttp(models.AbstractModel):
    _inherit = "ir.http"

    @classmethod
    def _rbl_schon_abgewiesen(cls):
        """Wurde DIESE Anfrage schon abgewiesen -- oder ist ihr Cursor zu?

        DIE FEHLERSEITE DARF NICHT NOCH EINMAL ABGEWIESEN WERDEN.

        Weist ``_match`` eine gesperrte Adresse mit ``Forbidden`` ab, rendert
        Odoo die Fehlerseite 403/404 im Website-Layout. Das ruft über
        ``website._is_canonical_url`` -> ``ir.http._url_localized`` erneut
        ``_match`` auf -- und die Prüfung hat dieselbe Anfrage ein zweites
        Mal abgewiesen. Folge (Log 30.11.2026): "Couldn't render a template
        for http status 403" (47x) und 404 (63x), Besucher bekamen 500
        statt 403. Bei erschöpftem Verbindungspool kommt dazu, dass der
        Cursor der Anfrage im zweiten Durchlauf schon geschlossen ist
        ("cursor already closed" in ``Eintrag.ist_gesperrt``).

        Gemerkt wird NUR die Abweisung (nicht jede Prüfung): Bei Anfragen,
        die weiterlaufen, prüft jede Wegfindungsrunde weiter wie bisher.
        Ein Fehler hier darf nie zum Fehler der Anfrage werden.
        """
        try:
            if getattr(request, "_web_rbl_abgewiesen", False):
                return True
            return bool(request.env.cr.closed)
        except Exception:  # noqa: BLE001
            return False

    @classmethod
    def _rbl_abweisung_merken(cls):
        try:
            request._web_rbl_abgewiesen = True
        except Exception:  # noqa: BLE001
            pass

    @classmethod
    def _match(cls, path_info):
        """Vor der Wegfindung: gesperrt? sondierend?"""
        if cls._rbl_schon_abgewiesen():
            return super()._match(path_info)
        try:
            antwort = cls._rbl_pruefen(path_info)
        except Exception:  # noqa: BLE001
            # DIESE ZEILE IST DIE WICHTIGSTE DER DATEI.
            #
            # Was hier auch schiefgeht -- ein Datenbankfehler, ein
            # kaputtes Muster, eine fehlende Tabelle --, es darf die
            # Anfrage nicht aufhalten. Ein Schutzmodul, das bei einem
            # eigenen Fehler die Webseite mitnimmt, ist schlimmer als
            # gar keines.
            _logger.exception("Web RBL: Pruefung gescheitert, Anfrage laeuft "
                              "unveraendert weiter.")
            antwort = None
        if antwort is not None:
            cls._rbl_abweisung_merken()
            raise antwort
        return super()._match(path_info)

    # ------------------------------------------------------------------
    # Anmeldeversuche, die nie bei der Kennwortpruefung ankommen
    # ------------------------------------------------------------------
    # WAS ALS "BACKEND" GILT.
    #
    # Bewusst eine Aufzaehlung und nicht "/web/": Unter /web/ liegen
    # auch die Sitzungsdateien, Bilder und Stildateien, die JEDE
    # oeffentliche Seite braucht. Wer /web/ pauschal sperrt, liefert
    # eine Webseite ohne Bilder aus und wundert sich.
    # Das PORTAL zaehlt mit dazu (/my/...). Dort sieht ein Kunde
    # seine Auftraege, Rechnungen und Tickets -- eine Anmeldung dort
    # ist dasselbe Risiko wie eine im Backend, nur mit anderer Maske.
    BACKENDWEGE = re.compile(
        r"^/(odoo|my|web/login|web/session|web/signup|web/reset_password|"
        r"web/database|web/dataset|web/webclient|xmlrpc|jsonrpc|"
        r"web/become|web/health)(/|$|\?|#)"
        r"|^/web/?$|^/web[#?]", re.I)

    ANMELDEWEGE = re.compile(
        r"^/(web/login|web/session/authenticate|web/signup|"
        r"web/reset_password|xmlrpc)", re.I)

    @classmethod
    def _handle_error(cls, exception):
        """Einen abgewiesenen Anmeldeversuch mitbekommen.

        DIE LUECKE, DIE DAS SCHLIESST
        ------------------------------
        Am 12.-14.09.2026 hat eine Adresse 18 mal auf ``/web/login``
        gepostet. Jeder dieser Versuche scheiterte an der
        CSRF-Pruefung, also VOR der Kennwortpruefung. Folge:

        * Odoos eigener Fehlversuchszaehler blieb auf null, denn er
          zaehlt erst in ``_login``.
        * Im Protokoll steht keine einzige Zeile "Login failed".
        * Die Mustererkennung sah nur ``/web/login`` -- einen voellig
          gewoehnlichen Pfad.

        Der Angriff war damit fuer jede unserer Abwehren unsichtbar,
        und die Adresse stand auf keiner Liste. Gefunden wurde er erst,
        weil jemand nach HTTP 400 auf einem Anmeldeweg gesucht hat.

        WARUM DAS KEIN FEHLALARM WIRD
        ------------------------------
        Ein gewoehnlicher Browser schickt das Merkmal immer mit; es
        steht im Formular, das er gerade geladen hat. Fehlt es oder ist
        es falsch, gibt es genau zwei Erklaerungen: eine abgelaufene
        Sitzung -- jemand hatte die Anmeldemaske sehr lange offen --
        oder ein Skript, das direkt postet, ohne die Seite zu holen.

        Das erste ist selten und einmalig, das zweite haeufig und in
        Serie. Genau dafuer gibt es die Schwelle: ``zaehlen`` bis
        ``web_rbl.schwelle.csrf`` erreicht ist, dann sperren. Wer sich
        einmal vertut, merkt nichts.
        """
        try:
            cls._rbl_anmeldefehler_pruefen(exception)
        except Exception:  # noqa: BLE001
            # Wie ueberall in diesem Modul: Was hier schiefgeht, darf
            # die Fehlerbehandlung von Odoo nicht mitnehmen. Eine
            # kaputte Fehlerseite waere schlimmer als ein uebersehener
            # Anmeldeversuch.
            _logger.exception(
                "Web RBL: Anmeldefehler konnte nicht geprueft werden.")
        # Ab hier wird eine Fehlerseite gebaut. Ihr Layout ruft ``_match``
        # erneut auf (kanonische Adresse); eine Sperre, die erst der Fehler
        # selbst ausgeloest hat (Falle bei 404), wuerde das Rendern abbrechen:
        # "Couldn't render a template for http status 404" (Log 06.12.2026).
        cls._rbl_abweisung_merken()
        return super()._handle_error(exception)

    @classmethod
    def _rbl_anmeldefehler_pruefen(cls, exception):
        from werkzeug.exceptions import BadRequest
        if not isinstance(exception, BadRequest):
            return
        if not request or not request.env:
            return
        pfad = ""
        try:
            pfad = request.httprequest.path or ""
        except Exception:  # noqa: BLE001
            return
        if not cls.ANMELDEWEGE.match(pfad):
            return

        Parameter = request.env["ir.config_parameter"].sudo()
        if Parameter.get_param("web_rbl.aktiv", "1") != "1":
            return
        if Parameter.get_param("web_rbl.csrf_aktiv", "1") != "1":
            return

        Herkunft = request.env["web.rbl.herkunft"].sudo()
        adresse = Herkunft.adresse()
        if not adresse or not Herkunft.sperrbar(adresse):
            return

        stufe = Parameter.get_param("web_rbl.muster.csrf", "sperren")
        if stufe not in (SPERREN, ZAEHLEN, MELDEN):
            stufe = SPERREN
        try:
            host = (request.httprequest.host or "")[:120]
            kennung = (request.httprequest.headers.get("User-Agent")
                       or "")[:255]
        except Exception:  # noqa: BLE001
            host, kennung = "", ""
        request.env["web.rbl.eintrag"].sudo().treffer_eigene_transaktion(
            adresse, pfad[:255], "csrf", host, stufe, kennung)

    # ------------------------------------------------------------------
    @classmethod
    def _rbl_pruefen(cls, path_info):
        """Gibt die abzuweisende Antwort zurück, oder None."""
        if not request or not request.env:
            return None
        Parameter = request.env["ir.config_parameter"].sudo()
        if Parameter.get_param("web_rbl.aktiv", "1") != "1":
            return None

        # RECHTSSEITEN WERDEN IMMER BEDIENT -- auch an gesperrte Adressen.
        #
        # Steht vor allem anderen: kein Zaehlen, kein Eintrag, kein 403.
        # Begruendung und Grenzen bei ``RECHTSSEITEN`` weiter unten.
        if cls._rbl_rechtsweg_frei(path_info, Parameter):
            return None

        Herkunft = request.env["web.rbl.herkunft"].sudo()
        adresse = Herkunft.adresse()
        if not adresse or not Herkunft.sperrbar(adresse):
            return None

        Eintrag = request.env["web.rbl.eintrag"].sudo()
        sperren = Parameter.get_param("web_rbl.sperren_aktiv", "0") == "1"

        # DIE FREILISTE STEHT VOR ALLEM ANDEREN.
        #
        # Nicht jede falsch beurteilte Adresse kostet gleich viel. Ein
        # Scanner aus einem Rechenzentrum kostet nichts -- die
        # Gegenstelle eines Standorttunnels kostet den Standort. Am
        # 24.09.2026 hat ein zu breites Muster genau das getroffen:
        # 4.649 verworfene Pakete, und der Tunnel stand nur deshalb
        # noch, weil seine Sicherheitsverbindung aelter war als der
        # Listeneintrag.
        #
        # Wer hier steht, wird weiterhin geprueft und weiterhin
        # verbucht -- nur die Folge entfaellt. Das ist der Unterschied
        # zu einer Ausnahme in der Firewall: Die macht blind, diese
        # macht nur geduldig.
        freigestellt = request.env["web.rbl.freiliste"].sudo().ist_frei(
            adresse)

        # 0. HAT JEMAND EINEN KANARIENWERT ABGERUFEN?
        #
        # Das steht VOR der Mustererkennung, weil es die schärfere
        # Aussage ist. Ein Kanarienpfad existiert nur in einer von uns
        # ausgelieferten Fälschung -- wer ihn abruft, hat gelesen und
        # gehandelt. Fehlalarm ausgeschlossen.
        Koeder = request.env["web.rbl.koeder"].sudo()
        angebissen = Koeder.anbiss_pruefen(path_info, adresse)
        if angebissen:
            cls._rbl_hochrisiko(adresse, angebissen)
            return cls._rbl_abweisen(Parameter, adresse)

        muster, stufe = cls._rbl_muster(path_info, Parameter)

        # Die Abfragezeichenfolge: SQL-, Skript-, Datei- und
        # Befehlseinschleusung. Sie gilt, wenn der PFAD nichts Schwereres
        # ergeben hat.
        pfad_buchung = path_info
        if not muster or stufe != SPERREN:
            abfrage_muster, abfrage_stufe, abfrage_text = \
                cls._rbl_abfragemuster(Parameter)
            if abfrage_muster:
                muster, stufe = abfrage_muster, abfrage_stufe
                pfad_buchung = ((path_info or "") + "?" + abfrage_text)[:250]

        # LAENDERREGEL -- nur, wenn jemand eine angelegt hat.
        #
        # Ohne Eintrag in web.rbl.land passiert hier gar nichts. Die
        # Sperre nach Land ist eine Option, die niemand
        # voreingestellt bekommt: Die Angreifer in unserer eigenen
        # Liste kommen ueberwiegend aus Google-Cloud-Bereichen in
        # Belgien, Finnland und den Niederlanden -- eine Sperre fuer
        # alles ausserhalb des deutschsprachigen Raums haette sie
        # NICHT getroffen, wohl aber eigene Leute im Urlaub.
        #
        # Wer sie einschaltet, soll einen konkreten Anlass haben.
        if not freigestellt:
            try:
                land_jetzt = request.geoip.country_code or ""
            except Exception:  # noqa: BLE001
                land_jetzt = ""
            if land_jetzt:
                landregel = request.env["web.rbl.land"].sudo().stufe_fuer(
                    land_jetzt)
                if landregel == "frei":
                    # Ausnahme in die andere Richtung: Dieses Land wird
                    # von keiner Laenderregel erfasst.
                    landregel = ""
                elif landregel == "kein_backend":
                    landregel = (SPERREN if cls.BACKENDWEGE.search(
                        path_info or "") else MELDEN)
                if landregel and (not muster or landregel == SPERREN):
                    muster, stufe = "land", landregel

        # FREMDE BEDROHUNGSLISTEN -- nachrangig, nie vorrangig.
        #
        # Sie greifen nur, wenn kein eigenes Muster zutrifft. Das ist
        # Absicht: Ein eigener Befund ("diese Adresse hat bei uns
        # /.env gesucht") ist ein Beleg, eine fremde Liste ist eine
        # Behauptung ueber Verkehr, den wir nie gesehen haben. Wo wir
        # selbst etwas beobachtet haben, zaehlt das.
        #
        # Die Vorgabe jeder Quelle ist "melden". Wer eine fremde Liste
        # scharf schaltet, uebernimmt fremdes Urteil -- das soll eine
        # Entscheidung sein und keine Voreinstellung.
        if not muster:
            fremd = request.env["web.rbl.fremdliste"].sudo().stufe_fuer(
                adresse)
            if fremd == "kein_backend":
                # DER MITTELWEG: lesen ja, anmelden nein.
                #
                # Fuer Tor-Ausgangsknoten ist das meist die richtige
                # Antwort. Wer anonym lesen will, soll das duerfen --
                # das ist ein berechtigtes Anliegen und in manchen
                # Laendern die einzige Art, eine Seite ueberhaupt zu
                # erreichen. Wer anonym Kennwoerter durchprobieren
                # will, nicht.
                #
                # Eine Ganzsperre waere hier zu grob und eine blosse
                # Meldung zu wenig.
                if cls.BACKENDWEGE.search(path_info or ""):
                    muster, stufe = "fremdliste", SPERREN
                else:
                    muster, stufe = "fremdliste", MELDEN
            elif fremd:
                muster, stufe = "fremdliste", fremd

        if freigestellt and stufe == SPERREN:
            # Erfassen ja, sperren nein. Der Treffer steht damit als
            # Befund in der Liste, und jemand kann beim Kunden
            # anrufen, statt dass der Tunnel stirbt.
            stufe = MELDEN

        # 1. IST DIE ADRESSE SCHON GESPERRT? DANN SOFORT UND BILLIG.
        #
        # Diese Abfrage steht hier, weil das Verbuchen darunter eine
        # EIGENE Datenbankverbindung öffnet. Am 25.09.2026 um 05:57 hat
        # eine einzelne Adresse 195 Sonden in einer Minute geschickt --
        # also 195 zusätzliche Verbindungen. Der Verbindungspool war
        # erschöpft, und danach scheiterten 28 Anfragen mit
        # ``PoolError: The Connection Pool Is Full``. Darunter waren
        # ECHTE BESUCHER, denn sie teilen sich denselben Pool.
        #
        # Das Abwehrmodul hat den Angriff damit in eine Störung
        # verwandelt -- genau das, was es verhindern soll. Der Angreifer
        # kam nicht herein, aber er hat die Seite lahmgelegt.
        #
        # Ist die Adresse bereits gesperrt, ist alles Nötige bekannt.
        # Jeder weitere Treffer kostet eine Verbindung und bringt
        # nichts: Die Sperre steht, die Frist läuft, die Muster sind
        # erfasst. Also wird hier abgewiesen, ohne zu verbuchen.
        #
        # Die Abfrage selbst läuft auf dem Cursor der Anfrage und kostet
        # keine zusätzliche Verbindung.
        if not freigestellt and Eintrag.ist_gesperrt(adresse):
            if sperren or muster:
                return cls._rbl_abweisen(Parameter, adresse)
            return None

        # 2. IST DIESE ANFRAGE SELBST EINE SONDE?
        #
        # Wer sperrt, wird immer abgewiesen -- auch im
        # Beobachtungsbetrieb. Das ist kein Sperren, sondern eine
        # Antwort auf eine Anfrage, die es nicht besser verdient:
        # Niemand ruft versehentlich ``/@fs/../../.env`` auf.
        #
        # Wer nur ZÄHLT, wird verbucht und durchgelassen. Das ist der
        # Fall ``traversal``: Ein fremder Webmaster mit einem falsch
        # gesetzten relativen Bildpfad soll seine Besucher nicht bei uns
        # aussperren. Der Treffer steht trotzdem in der Liste -- so
        # lässt sich nachsehen, was da eigentlich hereinkommt, bevor man
        # ihn scharf schaltet.
        if muster:
            # Die Domain gehoert zum Treffer, nicht nur der Pfad.
            #
            # Wir betreiben fuenf Webseiten hinter einem HAProxy. Ohne
            # den Host sagt ein Eintrag nur, DASS jemand klopft -- mit
            # ihm sagt er, WO. Das entscheidet zwei Fragen, die sich
            # sonst nicht beantworten lassen:
            #
            # * Bei einer Fehlkonfiguration: welchem Kunden gehoert die
            #   Domain, auf die sein NAS zeigt? Ohne das ist der Befund
            #   ein Achselzucken.
            # * Bei einem Sammler: greift er EINE Seite an oder alle
            #   fuenf? Der Rundumschlag ueber nicht zusammenhaengende
            #   Hosts ist genau die Signatur der Abmahnwelle 2022.
            #
            # Das Zugriffsprotokoll von werkzeug enthaelt den Host
            # NICHT -- nachtraeglich ist das nicht zu ermitteln. Nur
            # hier, zur Laufzeit, ist er zu haben.
            try:
                host = (request.httprequest.host or "")[:120]
            except Exception:  # noqa: BLE001
                host = ""
            # DIE KENNUNG KOMMT HIER GENAUSO AN WIE DER HOST.
            #
            # Odoo bekommt beide Kopfzeilen -- den Host braucht es
            # sogar zwingend, sonst koennte es bei fuenf Webseiten gar
            # nicht die richtige auswaehlen. Nur das Zugriffsprotokoll
            # von werkzeug schreibt keine von beiden mit.
            #
            # Daraus folgt: Fuer alles, was Odoo erreicht, braucht es
            # keinen Mitschnitt am Reverse Proxy, um zu wissen, WER da
            # klopft. Die Kennung trennt einen erklaerten Crawler
            # (GPTBot, Googlebot) von einem Headless-Browser und von
            # etwas Selbstgebautem -- und das ist der Unterschied
            # zwischen einem Gast, den man einlaedt, und einem, den
            # man aussperrt.
            try:
                kennung = (
                    request.httprequest.headers.get("User-Agent") or "")[:255]
            except Exception:  # noqa: BLE001
                kennung = ""
            # Das Herkunftsland, wenn die GeoLite2-Datenbank da ist.
            # Fehlt sie, gibt Odoo ein leeres Objekt zurueck und
            # country_code ist None -- kein Fehler, kein Aufwand.
            try:
                land = (request.geoip.country_code or "")[:4]
            except Exception:  # noqa: BLE001
                land = ""
            # JE ANFRAGE NUR EINMAL VERBUCHEN.
            #
            # ``_match`` wird für DIESELBE Anfrage mehrfach aufgerufen,
            # sobald sie weiterläuft: Odoos Wegfindung probiert
            # Sprachpräfixe und Rückfallpfade durch. Bei einem
            # sperrenden Muster fällt das nicht auf, weil die erste
            # Abweisung die Anfrage beendet -- bei "zaehlen" und
            # "melden" aber schon.
            #
            # Gemessen am 25.09.2026 nach dem Neustart: EINE Anfrage
            # auf /impressum.php erzeugte FÜNF Trefferzeilen und
            # treffer_anzahl 5; eine einzige Anfrage hob einen Eintrag
            # von 3 auf 8. Die Zähler der Fehlkonfigurations- und
            # Sammlereinträge waren damit rund fünffach zu hoch.
            #
            # Schlimmer als die falsche Zahl ist der Preis: Jede
            # Verbuchung öffnet eine eigene Datenbankverbindung. Fünf
            # je Anfrage ist genau die Verstärkung, an der am selben
            # Morgen schon der Verbindungspool erstickt ist -- und
            # ausgerechnet bei der Stufe, die billig sein sollte, weil
            # sie den Verkehr durchlässt.
            #
            # Die Markierung liegt in ``environ``: Das ist das
            # Wörterbuch dieser einen Anfrage, es lebt genau so lange
            # wie sie, und es ist unabhängig davon, ob Odoo dasselbe
            # ``request``-Objekt wiederverwendet. Gesetzt wird sie VOR
            # der Verbuchung -- scheitert die, soll es bei einem
            # Versuch bleiben und nicht bei fünf.
            umgebung = getattr(
                getattr(request, "httprequest", None), "environ", None)
            schon_gebucht = bool(
                isinstance(umgebung, dict) and umgebung.get("web_rbl.gebucht"))
            if not schon_gebucht:
                if isinstance(umgebung, dict):
                    umgebung["web_rbl.gebucht"] = True
                Eintrag.treffer_eigene_transaktion(
                    adresse, pfad_buchung, muster, host, stufe, kennung,
                    land)
            if stufe != SPERREN:
                # "zaehlen" und "melden" lassen durch. Ein defekter
                # Sync-Client wird nicht ausgesperrt, sondern gemeldet:
                # Sperren behebt den Defekt nicht, es verbirgt ihn.
                return None
            # Köder statt Abweisung -- nur wenn eingeschaltet und die
            # Obergrenze je Adresse noch nicht erreicht ist.
            koeder = cls._rbl_koeder(adresse, path_info, muster)
            if koeder is not None:
                return koeder
            return cls._rbl_abweisen(Parameter, adresse)

        # 3. Eine gewoehnliche Anfrage von einer noch nicht gesperrten
        #    Adresse: nichts zu tun. Der Fall "gelistet" ist oben unter
        #    Punkt 1 bereits erledigt.
        return None

    # Seiten, die es auf einer Firmenwebseite geben MUSS und die
    # Pruefdienste in allen Schreibweisen durchprobieren. Gemessen am
    # 25.09.2026: 92.205.178.32 rief /impressum, /Impressum,
    # /impressum/, /impressum.php, /impressum.html, /impressum.htm und
    # /impressum.asp ab -- offensichtlich ein Impressumspruefer, wie ihn
    # Rechtsdienste einsetzen. Gesperrt hat ihn ausgerechnet die
    # ``.php``-Variante.
    #
    # Wer das Impressum sucht, greift nicht an. Diese Namen sind
    # deshalb von jedem Muster ausgenommen.
    # WARUM DAS IMPRESSUM NICHT HARMLOS IST
    # --------------------------------------
    # Die erste Fassung nahm Pflichtseiten von JEDEM Muster aus: "Wer
    # das Impressum sucht, greift nicht an." Das ist zu gutgläubig.
    #
    # In Österreich lief 2022 eine Abmahnwelle wegen eingebundener
    # Google-Fonts. Die Analyse der Hosting-Protokolle zeigte damals,
    # dass die Schreiben nicht aus Einzelbesuchen stammten, sondern aus
    # einem automatisierten Rundumschlag: verschiedene, nicht
    # zusammenhängende Hosts IM ABSTAND VON MILLISEKUNDEN, offenkundig
    # ein Headless-Browser. Das Impressum ist dabei kein Beiwerk,
    # sondern das Ziel -- dort steht der Name, an den der Brief geht.
    #
    # Eine Pflichtangabe ist öffentlich, aber ihre maschinelle Ernte im
    # Bestand ist etwas anderes als ein Mensch, der nachsieht, mit wem
    # er es zu tun hat. Wer die Daten redlich braucht, bekommt sie aus
    # Firmenbuch, GISA oder WKO-Verzeichnis -- nicht durch Abgrasen
    # fremder Webseiten.
    #
    # ZWEI SÄTZE, DIE BEIDE GELTEN MÜSSEN
    # ------------------------------------
    # 1. Das Impressum MUSS für Menschen erreichbar bleiben. Es ist
    #    gesetzlich gefordert; eine Sperre, die es verdeckt, schafft
    #    genau den Verstoß, den der Sammler sucht. Gemessen: 2.836
    #    Aufrufe von ``/contactus``, 496 von ``/kontakt``, aus 999
    #    verschiedenen Adressen. Das sind Besucher.
    # 2. Wer Pflichtangaben MASCHINELL durchprobiert, gibt sich zu
    #    erkennen -- durch Schreibweisen, die es bei uns nicht gibt.
    #    Gemessen: ``/impressum.php`` 24, ``.htm`` 22, ``.asp`` 21,
    #    ``.html`` 30. Unsere Seiten haben keine Dateiendungen.
    #
    # Deshalb wird hier nicht ausgenommen, sondern HERABGESTUFT: Trifft
    # irgendein Muster auf eine Pflichtseite, heißt der Treffer
    # ``pflichtseite`` und bekommt dessen Stufe. Die Vorgabe ist
    # ``melden`` -- erfassen, durchlassen, sichtbar machen. Wer die
    # Ernte nicht will, stellt einen Parameter um::
    #
    #     web_rbl.muster.pflichtseite = sperren
    #
    # Der kanonische Pfad ``/impressum`` trifft auf KEIN Muster und
    # kommt hier gar nicht erst an -- er bleibt auch dann erreichbar,
    # wenn gesperrt wird. Betroffen sind nur die Schreibweisen, die
    # ein Mensch nie eintippt.
    # NICHT JEDE PFLICHTSEITE TRAEGT EINEN NAMEN.
    #
    # Gemessen am 25.09.2026 ueber siebzehn Tage: Von 24 Adressen, die
    # Pflichtseiten in fremden Schreibweisen abriefen, entfielen 14 auf
    # den Bereich 57.141.20.x -- Meta -- mit je genau einem Aufruf von
    # ``/SiteMap.aspx``. Das ist ein Suchmaschinen-Crawler, der einem
    # alten Link auf unsere fruehere ASP-Fassung folgt. Wer die
    # Sammlersperre einschaltet, wuerde ihn mitnehmen.
    #
    # Der Unterschied ist inhaltlich, nicht technisch: ``sitemap.xml``
    # und ``robots.txt`` sind Maschinendateien ohne eine einzige
    # personenbezogene Angabe. Sie zu holen ist die Aufgabe jedes
    # Crawlers. Das Impressum dagegen ist genau die Seite, auf der der
    # Name und die Anschrift stehen -- das, was ein Abmahnschreiben
    # braucht.
    #
    # Deshalb zwei Ausdruecke: Der eine kann auf Wunsch sperren, der
    # andere nie.
    IDENTITAETSSEITEN = re.compile(
        r"/(impressum|imprint|kontakt\w*|contact(us|s|-us)?|datenschutz|"
        r"privacy|agbs?|terms)([./]|$)", re.I)
    MASCHINENSEITEN = re.compile(
        r"/(sitemap\w*|robots|\.well-known/security)([./]|$)", re.I)

    # EINE SEITE, DIE ES NICHT GIBT UND AUF DIE NICHTS VERWEIST.
    #
    # Wer sie abruft, hat sie geraten. Auf diesem Server gibt es weder
    # /impressum noch /datenschutz -- gemessen am 25.09.2026 ueber alle
    # fuenf Webseiten, 404 auf jeder, und in website.page existiert
    # keine Seite mit einem dieser Namen. Es verweist auch nichts
    # darauf: Die Pflichtangaben stehen unter /contactus.
    #
    # Deshalb ist der Aufruf hier ein Ratevorgang wie /wp-admin. Der
    # Unterschied zu einer echten Sonde ist nur, dass er hoeflicher
    # aussieht.
    #
    # ABSICHTLICH NICHT DABEI: /kontakt, /contactus, /agbs, /terms.
    # Die GIBT es, und sie werden benutzt -- 2.836 Aufrufe von
    # /contactus und 496 von /kontakt in siebzehn Tagen, aus 999
    # verschiedenen Adressen. Sie hier aufzunehmen hiesse, Besucher
    # auszusperren.
    #
    # DIE VORGABE IST "ZAEHLEN", UND DAS MUSS SO BLEIBEN.
    # In einer gewoehnlichen Odoo-Installation GIBT es ein Impressum;
    # dort waere ein sperrendes Muster ein Fehlalarmgenerator. Nur wo
    # die Seite nachweislich fehlt, ist es richtig -- und dort per
    # Parameter:
    #
    #     web_rbl.muster.pflichtseite_fehlt = sperren
    #
    # WER DIESE SEITEN ANLEGT, MUSS DEN PARAMETER ZURUECKSTELLEN.
    # Sonst sperrt man Besucher von der eigenen, frisch angelegten
    # Impressumsseite aus -- und merkt es nicht, weil die Seite ja da
    # ist und fuer einen selbst funktioniert.
    # ``/privacy`` STEHT HIER BEWUSST NICHT.
    #
    # Es ist die Ausnahme, die die Regel bestaetigt: Die Seite gibt es
    # zwar ebenfalls nicht (404 auf allen fuenf Webseiten), aber die
    # Fusszeile ``theme_alan.alan_footer_1`` VERLINKT sie, und die
    # nutzen drei unserer Seiten.
    #
    # Wer dort auf "Datenschutz" klickt, waere damit fuer 24 Stunden
    # von allen fuenf Webseiten ausgesperrt worden -- fuer einen Klick
    # auf einen Link, den wir selbst gesetzt haben. Das waere der
    # schlimmste Fehlalarm, den dieses Modul bauen kann: einer, der
    # ausgerechnet die gewissenhaften Besucher trifft.
    #
    # Der richtige Weg ist umgekehrt: den toten Verweis reparieren
    # oder entfernen. Bis dahin bleibt /privacy unberuehrt.
    #
    # Die Lehre daraus gilt allgemein: "Es gibt die Seite nicht" ist
    # NICHT dasselbe wie "niemand kann darauf stossen". Bevor ein
    # weiterer Name hier hereinkommt, ist zu pruefen, ob irgendeine
    # Ansicht ihn verlinkt.
    FEHLENDE_SEITEN = re.compile(
        r"/(impressum|imprint|datenschutz|legal)([./]|$)", re.I)

    # Statische Dateien sind keine Seiten: Ein Bild, ein Stylesheet oder eine
    # Schrift mit "datenschutz" im Namen (z. B. /fleet365/bilder/datenschutz.svg,
    # das eine echte Seite einbindet) ruft ein normaler Browser von selbst ab.
    # Fehlt so eine Datei, darf das nie zu einer Sperre fuehren -- sonst
    # sperrt sich ein echter Besucher durch das blosse Laden der Seite aus.
    STATISCHE_DATEIEN = re.compile(
        r"\.(svg|png|jpe?g|gif|webp|avif|ico|bmp|css|js|map|woff2?|ttf|otf|eot)$",
        re.I)

    # RECHTSSEITEN: NIE 403, NIE GEZAEHLT, AUCH NICHT FUER GESPERRTE.
    #
    # Vorfall Dezember 2026: Der Pruefer von Google Play (Kennung
    # "PlayStore-Google", 66.249.88.x / 64.233.172.x) rief
    # ``/datenschutz`` auf fleet365.eu ab, wurde nach Sprache auf
    # ``/en/datenschutz`` umgeleitet -- und bekam 403, weil die
    # Seitenpruefung den Sprachvorsatz nicht kannte und
    # ``pflichtseite_fehlt`` auf "sperren" stand. Zwei seiner Adressen
    # standen danach dauerhaft auf der Liste; die App wurde wegen
    # "Datenschutz-Link nicht erreichbar" abgelehnt. Am 16.12. waren
    # ueber 700 Adressen allein wegen ``/<sprache>/impressum`` oder
    # ``/<sprache>/datenschutz`` gesperrt.
    #
    # Eine Rechtsseite, die ein Pruefer, ein Gericht oder ein Kunde
    # nicht abrufen kann, ist der groessere Schaden als ein Sammler,
    # der sie liest. Deshalb ist diese Liste GENAU und KURZ: nur die
    # kanonischen Pfade, wahlweise mit einem Sprachvorsatz
    # (``/en/...``, ``/pt-br/...``). Alles andere -- ``/impressum.php``,
    # ``/impressum/x``, ``/Impressum.html`` -- trifft hier nicht und
    # laeuft wie bisher durch die Muster.
    #
    # Was NICHT ausgenommen wird: eine Abfragezeichenfolge mit einem
    # Angriffsmuster (``/impressum?id=1 union select``). Wer das
    # schickt, liest kein Impressum.
    RECHTSSEITEN = re.compile(
        r"^(?:/[a-z]{2,3}(?:[-_][a-z0-9@]{2,8})?)?"
        r"/(?:datenschutz|impressum|konto-loeschen|robots\.txt|"
        r"security\.txt|\.well-known/security\.txt)/?\Z", re.I)

    # Was eine solche Seite zum Darstellen braucht: Odoos gebuendelte
    # Stil- und Skriptdateien und die Bilder. ``/web/static`` und
    # ``/website/static`` liefert Odoo ohnehin vor ``_match`` aus; sie
    # stehen hier, damit die Regel auch gilt, wenn sich das aendert.
    # Bewusst KEIN ``..`` und kein doppelter Schraegstrich -- und die
    # Ausnahme gilt nur, wenn KEIN Muster zutrifft (siehe
    # ``_rbl_rechtsweg_frei``): ``/web/static/../../.env`` bleibt eine
    # Sonde.
    RECHTSSEITEN_DATEIEN = re.compile(
        r"^(?!.*(?:\.\.|//))"
        r"/(?:web/(?:assets|image|static)|website/static)/", re.I)

    # Sprachvorsatz, wie Odoo ihn vor einen Seitenpfad stellt.
    SPRACHVORSATZ = re.compile(
        r"^/[a-z]{2,3}(?:[-_][a-z0-9@]{2,8})?(?=/.)", re.I)

    @classmethod
    def _rbl_rechtsweg_frei(cls, pfad, Parameter=None):
        """True, wenn diese Anfrage von der Sperrliste unberuehrt bleibt.

        Gilt fuer die Rechtsseiten selbst und fuer die Dateien, die ihre
        Darstellung braucht -- aber nie fuer eine Anfrage, auf die ein
        Sondenmuster zutrifft, weder im Pfad noch in der Abfrage.
        """
        pfad = pfad or ""
        if cls.RECHTSSEITEN.match(pfad):
            pass
        elif cls.RECHTSSEITEN_DATEIEN.match(pfad):
            # ``pflichtseite_fehlt`` raet Seitennamen; unter einem
            # Dateipfad (``/web/image/.../impressum``) sagt es nichts.
            name = cls._rbl_muster(pfad, Parameter)[0]
            if name and name != "pflichtseite_fehlt":
                return False
        else:
            return False
        return not cls._rbl_abfragemuster(Parameter)[0]

    @classmethod
    def _rbl_seite_vorhanden(cls, pfad):
        """True, wenn es unter ``pfad`` eine veroeffentlichte Webseite gibt.

        Wer eine vorhandene Pflichtseite (z. B. /impressum) aufruft, ist kein
        Scanner. Das Ergebnis wird fuenf Minuten je Datenbank und Pfad
        gemerkt; jeder Fehler gilt als "nicht vorhanden" (der Abruf zaehlt
        dann wie bisher).
        """
        try:
            env = request.env if request else None
        except Exception:  # noqa: BLE001
            env = None
        if env is None or "website.page" not in env:
            return False
        url = (pfad or "").split("?", 1)[0].split("#", 1)[0].rstrip("/") or "/"
        jetzt = time.monotonic()
        schluessel = (env.cr.dbname, url.lower())
        gemerkt = _SEITEN_CACHE.get(schluessel)
        if gemerkt and gemerkt[1] > jetzt:
            return gemerkt[0]
        # MIT UND OHNE SPRACHVORSATZ. ``website.page.url`` kennt nur
        # ``/impressum``; abgerufen wird auf einer mehrsprachigen Seite
        # aber ``/en/impressum``. Ohne diesen zweiten Versuch galt jede
        # uebersetzte Pflichtseite als "gibt es nicht" (16.12.2026).
        urls = [url]
        ohne = cls.SPRACHVORSATZ.sub("", url, count=1)
        if ohne != url:
            urls.append(ohne)
        bereich = [("url", "=ilike", u) for u in urls]
        if len(bereich) == 2:
            bereich.insert(0, "|")
        try:
            vorhanden = bool(env["website.page"].sudo().search_count(
                [("is_published", "=", True)] + bereich, limit=1))
        except Exception:  # noqa: BLE001
            _logger.exception("Web RBL: Seitenpruefung fuer %s fehlgeschlagen.", url)
            vorhanden = False
        if len(_SEITEN_CACHE) > 500:
            _SEITEN_CACHE.clear()
        _SEITEN_CACHE[schluessel] = (vorhanden, jetzt + 300)
        return vorhanden

    @classmethod
    def _rbl_muster(cls, pfad, Parameter=None):
        """(Name, Stufe) des ersten zutreffenden Musters, sonst ("", "").

        Die Reihenfolge in ``MUSTER`` entscheidet: ``traversal_ziel``
        steht vor ``traversal``, damit ``/@fs/../../.env`` als das
        schärfere von beiden erkannt wird und nicht als der harmlose
        Verzeichniswechsel.

        Die Stufe je Muster lässt sich über einen Systemparameter
        umstellen, ohne den Code anzufassen::

            web_rbl.muster.traversal  = sperren
            web_rbl.muster.php        = zaehlen
        """
        pfad = pfad or ""

        # DIE FALLE -- vor jedem Muster, weil sie die schaerfste
        # Aussage von allen ist.
        #
        # Ein zweites Modul (``web_rbl_website``, optional) legt einen
        # Verweis in jede Seite, der fuer Menschen unsichtbar ist und
        # ``rel="nofollow"`` traegt. Eine Suchmaschine, die sich an
        # die Regeln haelt, findet ihn nie oder folgt ihm nicht --
        # genau das ist der Unterschied, um den es hier geht: Indexieren
        # ist kein Angriff, aber wer eine Seite roh einliest und JEDEM
        # ``<a href>`` folgt, ohne auf Sichtbarkeit oder ``nofollow`` zu
        # achten, tut etwas anderes. Kein Mensch klickt einen Verweis,
        # den er nicht sehen kann.
        #
        # Anders als jedes Muster unten braucht die Falle keine
        # Vorgeschichte: Ein einziger Treffer ist so beweissicher wie
        # ein Koederanbiss, nur ohne dass vorher schon etwas anderes
        # angeschlagen haben musste.
        if Parameter is not None:
            falle = Parameter.get_param("web_rbl.falle_pfad") or ""
            if falle and pfad.rstrip("/") == falle.rstrip("/"):
                stufe = SPERREN
                gesetzt = Parameter.get_param("web_rbl.muster.falle")
                if gesetzt in (SPERREN, ZAEHLEN, MELDEN):
                    stufe = gesetzt
                return "falle", stufe

        for name, vorgabe, regel in MUSTER:
            if not regel.search(pfad):
                continue
            # Eine Pflichtseite wird herabgestuft, egal welches Muster
            # sie getroffen hat. Das ist zugleich das Sicherheitsnetz
            # fuer jedes kuenftige Muster: Das Impressum kann nicht
            # versehentlich gesperrt werden, sondern nur absichtlich.
            if cls.MASCHINENSEITEN.search(pfad):
                # sitemap/robots: immer nur zaehlen, nie sperrbar.
                # Kein Parameter hebt das auf -- ein Crawler, der
                # robots.txt holt, tut genau das, was wir von ihm
                # wollen.
                return "maschinenseite", ZAEHLEN
            if cls.IDENTITAETSSEITEN.search(pfad):
                name, vorgabe = "pflichtseite", MELDEN
            stufe = vorgabe
            if Parameter is not None:
                gesetzt = Parameter.get_param(f"web_rbl.muster.{name}")
                if gesetzt in (SPERREN, ZAEHLEN, MELDEN):
                    stufe = gesetzt
            return name, stufe

        # Kein Muster getroffen -- aber vielleicht eine Seite, die es
        # hier gar nicht gibt. Diese Pruefung steht ganz unten, damit
        # sie nie einem echten Muster vorgreift.
        if (cls.FEHLENDE_SEITEN.search(pfad)
                and not cls.STATISCHE_DATEIEN.search(pfad.split("?", 1)[0])
                and not cls._rbl_seite_vorhanden(pfad)):
            stufe = ZAEHLEN
            if Parameter is not None:
                gesetzt = Parameter.get_param(
                    "web_rbl.muster.pflichtseite_fehlt")
                if gesetzt in (SPERREN, ZAEHLEN, MELDEN):
                    stufe = gesetzt
            return "pflichtseite_fehlt", stufe
        return "", ""

    @classmethod
    def _rbl_abfragemuster(cls, Parameter=None):
        """(Name, Stufe, dekodierte Abfrage) des ersten Treffers, sonst ("", "", "")."""
        try:
            roh = request.httprequest.query_string or b""
        except Exception:  # noqa: BLE001
            return "", "", ""
        if not roh:
            return "", "", ""
        from urllib.parse import unquote_plus
        # Hoechstens 4 KB: Die Muster sind beschraenkt, aber das
        # Schutzmodul soll keine Anfrage von Megabyte-Laenge zerlegen.
        text = roh[:4096].decode("utf-8", "replace")
        # Zweimal dekodieren, damit %2527 nicht als harmlos durchgeht.
        text = unquote_plus(unquote_plus(text)).replace("\x00", "")
        for name, vorgabe, regel in ABFRAGEMUSTER:
            if not regel.search(text):
                continue
            stufe = vorgabe
            if Parameter is not None:
                gesetzt = Parameter.get_param(f"web_rbl.muster.{name}")
                if gesetzt in (SPERREN, ZAEHLEN, MELDEN):
                    stufe = gesetzt
            kurz = re.sub(r"[\x00-\x1f\x7f]", " ", text)[:160]
            return name, stufe, kurz
        return "", "", ""

    @classmethod
    def _rbl_falle_pfad_sicherstellen(cls):
        """Den Fallenpfad liefern, ihn beim ersten Aufruf anlegen.

        Bewusst NICHT bei der Installation erzeugt, sondern erst hier:
        Das Kernmodul soll ohne das optionale Website-Modul weiter
        genau nichts an den ausgelieferten Seiten aendern. Erst wer
        ``web_rbl_website`` installiert -- und damit eine Vorlage hat,
        die diesen Pfad tatsaechlich einbindet -- loest die Erzeugung
        aus.

        Der Pfad ist absichtlich unauffaellig und nirgends im Modul
        als Wort wiederzufinden, das ihn als unseren verraten wuerde.
        """
        if not request or not request.env:
            return ""
        Parameter = request.env["ir.config_parameter"].sudo()
        pfad = Parameter.get_param("web_rbl.falle_pfad")
        if not pfad:
            pfad = "/mitglieder-" + secrets.token_hex(6)
            Parameter.set_param("web_rbl.falle_pfad", pfad)
        return pfad

    # ------------------------------------------------------------------
    # Die Antwort
    # ------------------------------------------------------------------
    @classmethod
    def _rbl_hochrisiko(cls, adresse, koeder):
        """Den Anbiss in einer eigenen Transaktion festhalten.

        Wie beim Treffer: Die Anfrage bricht gleich mit ``Forbidden``
        ab, und deren Transaktion wird zurückgerollt. Ohne eigenen
        Cursor wäre die wichtigste Erkenntnis des ganzen Moduls die
        einzige, die verlorengeht.
        """
        try:
            Eintrag = request.env["web.rbl.eintrag"].sudo()
            Eintrag.hochrisiko_eigene_transaktion(adresse, koeder.kanarie)
        except Exception:  # noqa: BLE001
            _logger.exception(
                "Web RBL: Hochrisiko fuer %s konnte nicht vermerkt werden.",
                adresse)

    @classmethod
    def _rbl_koeder(cls, adresse, pfad, muster):
        """Eine Köderantwort, oder None.

        Gibt eine fertige Antwort zurück; der Aufrufer reicht sie als
        Ausnahme weiter, damit sie wie jede andere Abweisung den
        teuren Weg über die Webseitenvorlagen umgeht.
        """
        Koeder = request.env["web.rbl.koeder"].sudo()
        gebaut = Koeder.auslegen(adresse, pfad, muster)
        if not gebaut:
            return None
        inhalt, typ = gebaut
        from werkzeug.wrappers import Response as WerkzeugResponse
        from werkzeug.exceptions import HTTPException

        class _Koederantwort(HTTPException):
            """Eine 200er-Antwort im Gewand einer Ausnahme.

            ``_match`` kann nur durch eine Ausnahme aus dem normalen
            Weg ausbrechen. Eine HTTPException mit eigener Antwort ist
            der vorgesehene Weg dafür -- Odoo reicht sie unverändert
            durch, ohne Vorlage und ohne Protokollzeile.
            """
            code = 200

            def get_response(self, environ=None, scope=None):
                return WerkzeugResponse(
                    inhalt, status=200, content_type=typ)

        return _Koederantwort()

    @classmethod
    def _rbl_abweisen(cls, Parameter, adresse=None):
        """Wie auf eine gesperrte Adresse geantwortet wird."""
        art = Parameter.get_param("web_rbl.antwort", "leise")
        if art == "forbidden":
            return cls._rbl_forbidden(adresse)
        return cls._rbl_leise(adresse)

    @classmethod
    def _rbl_forbidden(cls, adresse=None):
        """403 mit der Adresse des Anfragenden im Text.

        Wer fälschlich abgewiesen wird (Prüfer, Kunde hinter einem
        Proxy), kann so seine Adresse und die Uhrzeit nennen, und wir
        finden den Eintrag sofort im Protokoll. Die Adresse ist die des
        Anfragenden selbst; werkzeug maskiert den Text für HTML.
        """
        if not adresse:
            return Forbidden()
        jetzt = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        return Forbidden(description=(
            "You don't have the permission to access the requested "
            "resource. Your IP address: %s. Time: %s." % (adresse, jetzt)))

    @classmethod
    def _rbl_leise(cls, adresse=None):
        """Ein schlichtes 403 ohne Vorlage.

        WARUM 403 UND NICHT 404 -- EIN IRRTUM UND SEINE KORREKTUR
        ----------------------------------------------------------
        Der erste Entwurf gab ``NotFound`` zurück, mit der Begründung,
        ein 404 sei für einen Scanner die langweiligere Antwort als ein
        403. Die Überlegung stimmt, der Weg dorthin nicht.

        Gemessen: Odoo behandelt ein ``NotFound`` aus der Wegfindung
        nicht als fertige Antwort, sondern als "keine Route gefunden --
        probiere den Rückfall". Es landet in ``_serve_ir_http_fallback``
        -> ``_serve_fallback()``, und das ist genau der teure Pfad mit
        Vorlagensuche und Stapelprotokoll, den dieses Modul vermeiden
        soll. Die Sonden kamen damit weiterhin als 500 zurück.

        ``Forbidden`` dagegen ist eine ECHTE Antwort: Odoo reicht sie
        durch, es gibt keinen Rückfall, keine Vorlage, kein Protokoll.
        Der Scanner erfährt damit zwar, dass hier etwas geschützt ist --
        das ist der Preis, und er ist ihn wert.
        """
        return cls._rbl_forbidden(adresse)
