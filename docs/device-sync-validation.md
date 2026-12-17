# Geräteabgleich prüfen

Die [Anleitung zur Umstellung](device-sync.md) beschreibt die Schritte vor dem Update und die Bedienung. Für Tests ausschließlich getrennte Installationen mit synthetischen Konten verwenden.

## Automatisierte Abnahme

```powershell
dotnet test PasswordPhraseProducer.Updates.Tests/PasswordPhraseProducer.Updates.Tests.csproj -c Release
```

| Prüfbereich | Testklassen | Erwartetes Ergebnis |
| --- | --- | --- |
| Migration, App-Schlüssel und Tresorpasswörter | `VaultStateCodecTests`, `VaultStateStorageTests`, `StorageCompatibilityTests` | Ältere Daten bleiben lesbar. Ein erneutes Öffnen oder Ändern des Tresorpassworts verlängert keine Frist. Widersprüchliche Daten stoppen den Vorgang. |
| Konflikte, Entwürfe und verschiedene Kennungen | `MergeEngineTests`, `SyncAcceptanceTests` | Bei 14 verschiedenen Fassungen ist zunächst keine gewählt. Eine Sammelauswahl mit zwei Ausnahmen liefert auf beiden Seiten dieselben zwölf und zwei Fassungen. |
| Verbindung und Unterbrechungen | `LocalTransferTests`, `LocalTransferVaultsTests` | Beide Teilnehmer prüfen einander. Nach einer Sperre dürfen offene Freigaben nicht fortbestehen. Eine Wiederaufnahme berücksichtigt nur noch passende Entscheidungen. |
| Schreiben, Neustart und gleichzeitiger Editor | `SyncStorageTests`, `VaultStateStorageTests` | Ein Abbruch vor der Speicherentscheidung erhält die ursprünglichen Dateien. Nach der Entscheidung schließt ein erneutes Entsperren die lokale Übernahme ab. |
| Verlauf und Backup | `SyncWorkspaceTests`, `DeviceBackupTests`, `FullBackupIntegrityTests` | Berichte eines dritten Geräts ändern keinen direkten Vergleichsstand. Alte und neue verschlüsselte Backups werden geprüft. Manipulierte Abschnitte werden abgelehnt. |

## Stichprobe am 17.12.2026

Zwei separat eingerichtete Android-16-Emulatoren im virtuellen Netzwerk verwendeten unterschiedliche App- und Tresorpasswörter. Auf dem ersten Gerät wurde ein Passwort angelegt, gelöscht und aus dem Papierkorb wiederhergestellt. Das zweite Gerät hatte zunächst keinen Tresor. Die Verbindung erfolgte über IP-Adresse, Port und sechs Sitzungswörter. Die Prüfcodes stimmten überein.

Bei einem absichtlich falschen Tresorpasswort blieb die erneute Eingabe möglich. Das andere Gerät zeigte an, wo eine Freigabe ausstand. Die Vorschau wies einen neuen aktiven Eintrag und eine Papierkorbänderung für das zweite Gerät aus. Beide Teilnehmer bestätigten den Abschluss und zeigten dieselbe Vorgangskennung. Die lokale Neuberechnung ergab null ausstehende Änderungen. Beim zweiten Durchgang mit umgekehrten Rollen ergab die Vorschau auf beiden Seiten null Änderungen, auch im Papierkorb. Beide Geräte meldeten den Abschluss.

Der Test mit zwei Emulatoren deckt die manuelle Verbindung ab. Vor einer Veröffentlichung zusätzlich Windows und Android im selben realen WLAN in beiden Rollen prüfen. Dazu QR-Code mit der Kamera scannen, Windows Hello und Android-Biometrie verwenden, die Verbindung während der Prüfung trennen und die Entscheidungen nach dem erneuten Verbinden kontrollieren. Die eigentliche Systemdateiauswahl für Sicherung und Wiederherstellung ebenfalls auf beiden Plattformen prüfen.

## Größe und Laufzeit des Vergleichs

```powershell
dotnet test PasswordPhraseProducer.Updates.Tests/PasswordPhraseProducer.Updates.Tests.csproj -c Release --filter FullyQualifiedName~SyncAcceptanceTests --logger "console;verbosity=detailed"
```

Ein isolierter .NET-9-Testlauf unter Windows verwendete 1.000 aktive Anmeldungen, 1.000 frühere Fassungen und 2.000 Berichte. Gemessen wurden der Aufbau beider Vergleichslisten, die Ermittlung und Serialisierung der fehlenden Daten in einer Richtung, die Rekonstruktion, die Inhaltsprüfung und ein Vergleich. Die Größen sind JSON-Bytes in der gemessenen Richtung. Die Speicherspitze gilt jeweils für den gesamten Testprozess bis zum Messzeitpunkt.

| Fall | Vergleichsliste | Zusätzliche Daten | Laufzeit | Speicherspitze |
| --- | ---: | ---: | ---: | ---: |
| Erstabgleich mit leerem Gerät | 424.112 B | 3.967.918 B | 963 ms | 157,6 MiB |
| Unverändert | 424.112 B | 141 B | 1.258 ms | 159,5 MiB |
| Eine Bearbeitung und zugehörige Vorversion | 424.218 B | 3.278 B | 1.027 ms | 160,9 MiB |

Die Vergleichsliste wird bei jedem Durchgang übertragen. Auch bei unverändertem Bestand müssen die Geräte die Inhalte prüfen. Diese Messung enthält weder Netzwerk- und TLS-Laufzeiten noch Entsperrung, Bedienung oder Dateizugriffe. Der Test prüft die Zahl der enthaltenen Fassungen und Berichte. Die konkreten Zeit- und Speicherwerte sind von der Umgebung abhängig.
