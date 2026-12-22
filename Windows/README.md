# Simple Network Scanner for Windows

Same features as the Mac app, built with WinUI 3 for Windows 10 (version 2004 or later) and Windows 11, x64 and ARM64. The interface is English or German, depending on the display language of Windows.

| Folder | Content |
| --- | --- |
| `ScanKit` | Scan core in C#. The pure logic also runs on a Mac, network access only on Windows. |
| `ScanKit.Tests` | Tests: `dotnet test ScanKit.Tests` |
| `App` | Interface. Can only be built on Windows. |
| `Setup` | Installs for the signed-in user, without administrator rights |
| `scancli` | Command line scan for testing |

## Building (on Windows, .NET SDK 10)

```powershell
.\publish.ps1
```

The result is in `dist`: for each processor type a setup and a ZIP that runs without installation.

## Texts

The English text in the source code is the key: `L("Copy")` in C#, `{local:Tr Key='Copy'}` in XAML. German translations come from the Mac app's `Localizable.strings`. `ScanKit/windows.de.strings` contains only what is missing there or reads differently on Windows. A test reports missing and unused entries.

## Differences from the Mac app

- Windows finds foreign IP addresses without administrator rights (`ResolveIpNetEntry2`).
- Listening is a separate option. The app then starts itself once more with administrator rights and reads the output of `pktmon`. This helper process ends with the search.
- Data is stored in `%LOCALAPPDATA%\Netzwerkscanner`, regardless of the language.
