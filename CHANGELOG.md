# Changelog

The section of a version becomes the text of its release.

## [Unreleased]

## [0.0.1] - 2026-12-30

The first version.

- A syslog server and viewer for Windows 10 and 11: it saves what routers and other network devices send
  and shows it live, with an explanation of each message. What it does is in the [README](https://github.com/builtwithrust/logpie#readme).
- To use it, unpack the zip into a folder of its own and start `logpie.exe`. There is no installer: settings and
  data stay next to the exe. It needs the WebView2 runtime, which Windows 11 has.
- Windows may warn about an unknown publisher: the exe has no code-signing certificate.
- Later versions arrive by themselves. About says how often it checks, and only downloads signed by the author are
  installed.
