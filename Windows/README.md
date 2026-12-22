# Netzwerkscanner für Windows

Gleicher Funktionsumfang wie die Mac-App, als WinUI-3-App für Windows 10 (ab Version 2004) und Windows 11, x64 und ARM64.

| Ordner | Inhalt |
| --- | --- |
| `ScanKit` | Scan-Kern in C#. Die reine Logik läuft auch auf dem Mac, der Netzwerkzugriff nur unter Windows. |
| `ScanKit.Tests` | Tests: `dotnet test ScanKit.Tests` |
| `App` | Oberfläche. Lässt sich nur unter Windows bauen. |
| `Setup` | Installiert für den angemeldeten Benutzer, ohne Administratorrechte |
| `scancli` | Scan auf der Kommandozeile zum Testen |

## Bauen (unter Windows, .NET SDK 10)

```powershell
.\publish.ps1
```

Das Ergebnis liegt in `dist`: je Prozessorart ein Setup und ein ZIP zum Ausführen ohne Installation.

## Unterschiede zur Mac-App

- Fremde IP-Adressen findet Windows ohne Administratorrechte (`ResolveIpNetEntry2`).
- Mithören ist eine eigene Option. Dafür startet die App sich selbst noch einmal mit Administratorrechten und liest `pktmon` mit. Dieser Hilfsprozess endet mit der Suche.
- Daten liegen in `%LOCALAPPDATA%\Netzwerkscanner`.
