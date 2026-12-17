# Geräte synchronisieren und ältere Fassungen wiederherstellen

## Vor dem Wechsel von der alten Dateisynchronisierung

**Hole vor dem Update alle Änderungen aus der bisherigen Sync-Datei auf ein Gerät.** Die neue Version ersetzt die Dateisynchronisierung und die einseitige Geräteübertragung. Sie öffnet, ändert und löscht die alte Sync-Datei nicht.

1. Öffne mit der bisherigen App die eingerichteten Tresore und übernimm noch ausstehende Änderungen aus der Sync-Datei. Prüfe insbesondere Einträge, die nur auf einem Gerät oder nur in der Datei vorhanden waren.
2. Erstelle mit der bisherigen Version ein verschlüsseltes **Gesamtbackup**. Sichere bei unterschiedlichen lokalen Beständen jedes Gerät separat. Bewahre das Datei-Passwort getrennt auf.
3. Aktualisiere beide Geräte. Verwende für den Abgleich die neue App auf beiden Seiten. Alte QR-Codes und Einladungen der einseitigen Übertragung sind inkompatibel.
4. Entsperre nach dem Update jeden eingerichteten Tresor und prüfe seine Einträge. Die App übernimmt unterstützte lokale Altbestände beim ersten autorisierten Öffnen in das neue Format. Verwende anschließend keine ältere App mit den umgestellten Tresoren.

Falls das Update schon installiert ist und Änderungen ausschließlich in der alten Sync-Datei liegen, bewahre die Datei auf. Nutze eine noch vorhandene ältere Installation mit Zugriff auf diese Datei, um die Änderungen zu übernehmen und ein verschlüsseltes Gesamtbackup zu erstellen. Importiere dieses anschließend in der neuen App.

## Zwei Geräte abgleichen

Verbinde beide Geräte mit demselben privaten Netzwerk. Ein Gastnetz mit getrennten Teilnehmern oder eine Firewall kann die direkte Verbindung blockieren. Öffne auf beiden Geräten **Einstellungen → Daten → Geräte synchronisieren**.

1. Wähle auf einem Gerät **Verbindung erstellen**. Falls mehrere Netzwerkadressen angeboten werden, wähle das Netzwerk, in dem das andere Gerät erreichbar ist. Auf diesem Gerät prüfst du später die Änderungen.
2. Wähle auf dem zweiten Gerät **Verbindung beitreten**. Scanne den QR-Code oder übertrage IP-Adresse, Port und die sechs Sitzungswörter. Zeige die Einladung nur dem eigenen zweiten Gerät.
3. Vergleiche den Prüfcode auf beiden Geräten. Bei einer Abweichung brich ab und erstelle eine neue Verbindung. Bei Übereinstimmung bestätige auf beiden Geräten **Verbindung freigeben**.
4. Entsperre auf beiden Seiten die angeforderten Tresore. Dafür gelten die jeweiligen lokalen Passwörter, biometrischen Einstellungen und Versuchslimits. Für einen bisher fehlenden Tresor richtest du einen eigenen lokalen Schutz ein. Das lokale Passwort kann auf jedem Gerät verschieden sein.
5. Prüfe auf dem Gerät mit dem QR-Code die Vorschau pro Tresor und Zielgerät. Das andere Gerät zeigt an, wo eine Entscheidung aussteht. Beide Geräte können Änderungen beisteuern.
6. Kläre offene Unterschiede und wähle **Vorschau aktualisieren**. Prüfe die neuen Zahlen und gegebenenfalls weitere Fragen zu Verknüpfungen. Wähle anschließend **Abgleich auf beiden Geräten bestätigen**. Lass die App auf beiden Geräten geöffnet, bis der Abschluss angezeigt wird.

Der Abgleich ist ein manueller Vorgang zwischen zwei Geräten. Um ein drittes Gerät einzubeziehen, verbinde es anschließend mit einem der aktualisierten Geräte. Bringt es weitere Änderungen mit, gleiche danach auch das übrige Gerät erneut ab.

### Entscheidungen in der Vorschau

| Situation | Was passiert |
| --- | --- |
| Im ersten Abgleich unterscheiden sich Fassungen desselben Eintrags ohne nachweisbare gemeinsame Grundlage. | Du wählst die gültige Fassung. Du kannst nach Gerät oder bekannter Änderungszeit vorauswählen und einzelne Entscheidungen ändern. Bei unbekannter oder gleicher Zeit bleibt die zeitliche Vorauswahl offen. |
| Eine bekannte Fassung wurde am PC in eine andere Kategorie verschoben und am Smartphone um eine Notiz ergänzt. | Die App übernimmt beide Änderungen. |
| Beide Geräte haben das Passwort unterschiedlich geändert oder ein Gerät hat den Eintrag gelöscht und das andere ihn bearbeitet. | Die App fordert eine Entscheidung an. Passwort, Anmeldeziel und 2FA-Verknüpfung werden gemeinsam geprüft. |
| Zwei unabhängig angelegte Konten sind in allen relevanten Daten identisch. | Die App fasst sie zusammen. Verknüpfte Passwörter folgen der gültigen Authenticator-Kennung. |
| Zwei Konten sehen nur ähnlich aus. | Du kannst eine Fassung übernehmen oder **Beide getrennt behalten**. Ein gleicher Name allein genügt für eine automatische Zusammenführung nicht. |
| Zwei Geräte haben verschiedene Backup-Codes derselben Liste verwendet. | Die Markierungen werden pro Code zusammengeführt. Bei einem konkurrierenden Austausch der Liste prüfst du die gültige Fassung. |

Passwörter, Authenticator-Secrets und einzelne Backup-Codes bleiben in der Vorschau verborgen. Die Freigabe eines laufenden 2FA-Codes, biometrische Zugangsdaten und lokale Tresorschlüssel bleiben auf dem jeweiligen Gerät.

## Was ist seit dem letzten Abgleich passiert?

Unter **Einstellungen → Daten → Geräte & Verlauf** findest du die letzte direkte Bestätigung je Gerätepaar. Wähle **Lokale Änderungen prüfen** und entsperre die angeforderten Tresore. Die Übersicht zeigt Änderungen auf dem gerade benutzten Gerät. Was auf dem anderen Gerät seitdem passiert ist, erfährst du beim nächsten direkten Abgleich.

Die Zahlen beziehen sich auf Einträge. Fünf Änderungen derselben Notiz zählen als ein geänderter Eintrag. Neue, geänderte und gelöschte aktive Einträge werden getrennt von Papierkorbänderungen ausgewiesen. Auch bei unverändertem aktivem Bestand können Vorversionen, Löschinformationen oder Berichte übertragen werden.

Der **gemeinsame Verlauf** enthält die Geräte, den Zeitpunkt, den Status und unter **Änderungen je Tresor** die Summen pro Richtung. Berichte bleiben über sieben Tage hinaus erhalten. **Bericht löschen** und **Verlauf leeren** entfernen die ausgewählten Berichte beim nächsten Abgleich auch auf den weiteren Geräten. Die letzte lokale Bestätigung eines Gerätepaars bleibt erhalten.

### Unterbrechung oder fehlende Bestätigung

Ein Gerät kann bereits gespeichert haben, während die Bestätigung der anderen Seite noch fehlt. Prüfe den Status unter **Geräte & Verlauf**. Verbinde dieselben Geräte erneut und entsperre die Tresore. Die App prüft den aktuellen Stand. Gespeicherte Entscheidungen für unveränderte Fassungen kannst du erneut prüfen. Inzwischen geänderte Fassungen können neue Entscheidungen erfordern. Setze währenddessen keinen Tresor zurück.

## Papierkorb je Tresor

Öffne im entsperrten Passwort-Tresor, Datentresor oder Authenticator das Papierkorbsymbol neben der Suche. Eine Zeile zeigt die frühere Fassung, den Anlass, das Gerät, den Zeitpunkt und den Ablauf. Dazu gehören gelöschte Einträge und frühere Fassungen nach Änderungen, Zusammenführungen und Wiederherstellungen.

- **Wiederherstellen** übernimmt die gesamte frühere Fassung als neuen aktiven Stand. Prüfe die betroffenen Felder. Für erneut freizugebende Autofill-Ziele und den Austausch einer Backup-Code-Liste ist eine ausdrückliche Bestätigung erforderlich. Verbrauchsstände werden berücksichtigt. Ein nicht mehr verfügbares Authenticator-Konto wird dabei nicht wiederhergestellt.
- **Früheres Passwort** ist eine Ausnahme für Altbestände. Die App übernimmt das bisher separat gespeicherte Passwort einmalig für sieben Tage ab der Übernahme. Bei der Wiederherstellung bleibt der übrige aktuelle Eintrag erhalten. Ist dieser gelöscht, stelle zuerst den Eintrag wieder her.
- **Vorgemerkte Passwörter** werden aus Vorversionen entfernt. Einen verworfenen oder ersetzten Entwurf kannst du daraus nicht zurückholen. Ein auf dem anderen Gerät bereits bestätigtes aktives Passwort bleibt von der Entfernung des Entwurfs unberührt.
- **Endgültig löschen** entfernt die ausgewählte Fassung. **Papierkorb leeren** entfernt nach Bestätigung alle dort vorhandenen Fassungen dieses Tresors. Die Löschungen werden beim nächsten Abgleich weitergegeben.

Die Frist beträgt sieben Tage ab dem ursprünglichen Ereignis. Ein späterer Abgleich oder Import verlängert sie nicht. Die App prüft den Ablauf beim Zugriff. Bei geschlossener App kann die physische Bereinigung erst beim nächsten Zugriff erfolgen. Achte auf korrekte Geräteuhren.

## Verschlüsseltes Gesamtbackup

Wähle unter **Einstellungen → Daten → Gesamtbackup** die Aktion **Alles exportieren**. Entsperre die angeforderten Tresore und vergib ein eigenes Datei-Passwort. Das neue Gesamtbackup enthält alle eingerichteten Tresore, gültige Vorversionen, Verknüpfungen, Löschinformationen und den gemeinsamen Verlauf. Geräteidentität, biometrische Freigaben und lokale Entscheidungen unterbrochener Sitzungen bleiben auf dem Gerät.

Wähle **Alles importieren**, öffne die Sicherungsdatei mit dem Datei-Passwort und prüfe die Änderungen gegenüber dem lokalen Stand. Wähle nach der Prüfung **Import bestätigen**. Aktuelle Sicherungen verwenden Version 4. Unterstützte Gesamtbackups der Version 3 und ältere Sicherungen der Version 2 können eingelesen werden. Bei Version 2 lässt sich die Vollständigkeit der enthaltenen Tresore nicht sicher prüfen. Bestätige die zusätzliche Warnung nur, wenn du der Herkunft und Vollständigkeit vertraust. Die maximale Dateigröße beträgt 128 MiB.

**Bereits exportierte Dateien bleiben unverändert.** Eine endgültige Löschung in der App kann vorhandene Backups, alte Sync-Dateien und Kopien in anderen Speichern nicht nachträglich bereinigen. Ein neu eingerichtetes Gerät kennt spätere Löschungen erst nach Übernahme entsprechender Informationen. Behalte das beim Umgang mit älteren Sicherungen im Blick.
