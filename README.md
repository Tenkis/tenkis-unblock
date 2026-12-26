# Tenki's Unblock

A small Windows program that opens websites your internet provider blocks. You install it once and it finds the settings that suit your connection by itself.

Some people in our community had problems with GoodbyeDPI: certain websites were slow or didn't load properly. Tenki's Unblock was made to solve that.

## Download

1. Open [Releases](https://github.com/Tenkis/tenkis-unblock/releases) and download the newest `TenkisUnblock-Setup` file.
2. Open it and accept the administrator prompt.
3. Press **1** or **2**:
   - **1, always on:** it starts with Windows and works in the background. An icon next to the clock lets you turn it off and on.
   - **2, only when you open it:** it works while its window is open.

If Windows shows a blue warning, click **More info > Run anyway**. The warning appears because the program isn't signed.

Close GoodbyeDPI, zapret and similar tools first. You don't need them at the same time.

You need Windows 10 or 11 (64-bit) on an Intel or AMD processor.

## Turn it off or on

- **Always on:** click the green padlock icon next to the clock. Windows may hide it behind the **^** arrow. The menu has:
  - **Turn off** and **Turn on**. The icon is gray while the program is off.
  - **Start with Windows**: untick it if you only want the program when you open it from the Start menu.
  - **Turn off and exit**: also removes the icon. Open **Tenki's Unblock** from the Start menu to bring it back.
- **Only when you open it:** close the window to stop it.

If you turn it off but leave **Start with Windows** ticked, it is on again after a restart. To remove the program completely, open **Settings > Apps > Installed apps**.

## What it does by itself

- **It picks a method for your connection.** On mine this took about a second, and you can already use the internet meanwhile.
- **If one site doesn't open, it looks for another method for that site only.** It remembers the method that works. Sites that already open are left alone.
- **On another network it picks again.** It also remembers the networks it already knows.
- **If its DNS servers are blocked too, it asks over HTTPS.**

## Speed

Only DNS lookups and the first packets of a connection go through the program. Downloads, uploads and games don't.

Measured on my connection, 24 downloads each way in turns:

| | Download (median) | Small page (median) |
| --- | --- | --- |
| Without the program | 328 Mbit/s | 30 ms |
| With the program | 326 Mbit/s | 31 ms |

A blocked site can take a few seconds longer the first time, while the program looks for a method.

## Tested on

| Provider | Windows | Blocks found | Result |
| --- | --- | --- | --- |
| TurkNet (Turkey), home connection | 11 | DNS: discord.com, discord.gg, pastebin.com | Works with `ttl=3` |

That is the only real connection I have tested so far. It has no site name filter, so I tested that part with a simulated filter on my own computer: four sites that it blocked or broke opened again after 1 to 3 seconds. Please tell me how it works on your connection and I'll add it to this list.

## Report a problem

Your reports help me improve the program. You can also use this to say that it works or to suggest something.

1. Open **Report a problem** in the Start menu or in the icon's menu and answer three short questions. If the program's window is open, close it first.
2. The program tests your connection and shows you a report. It lists what is blocked, which methods opened it, and any sites that didn't open while you were using the program.
3. Press **Enter** to open the report page here on GitHub, paste the report with **Ctrl+V** and submit it. You need a GitHub account.

You don't need to write down which sites failed. The program notices them while it runs and keeps the last 20 names in `failed-sites.txt` on your computer. When you make a report, it tries them again, adds only the ones that still don't open, and deletes the list.

The program doesn't send the report by itself. The report has your answers, the test results, the names of sites that failed or needed their own method, your Windows build number and the program's version. It doesn't have your name or IP address. Issues on GitHub are public, so read the report before you submit it and delete any line you don't want to share.

**Watch out for fake help.** Strangers may answer your report with a "fix". I will never ask you to paste a command into PowerShell or to download a file from anywhere except [Releases](https://github.com/Tenkis/tenkis-unblock/releases). Such a command can infect your computer.

## Good to know

- **This is not a VPN.** It doesn't hide your IP address, and your provider can still see which sites you connect to.
- **It can't open every site.** If your provider blocks a site's IP address, only something like a VPN helps.
- Your DNS lookups go to AdGuard's non-filtering server, or to Quad9 if AdGuard doesn't answer. These lookups are not encrypted. If neither answers, they go to Cloudflare or Google over HTTPS.
- It doesn't change your Windows DNS settings. Everything goes back to normal when you turn it off.

## If something doesn't work

- **A site still doesn't open after you turn the program on:** close your browser completely and open it again. Browsers can remember the wrong address from before for about five minutes. If the browser was closed, wait a few seconds and reload the page.
- **A game complains:** some anti-cheat systems don't like the WinDivert driver, and it stays loaded until the next restart. Untick **Start with Windows** and restart your computer before you play, or uninstall the program.
- **Your antivirus shows a warning:** WinDivert is often flagged because it can change network packets. All the code is here, and you can build the program yourself (see below).

If these don't help, open **Report a problem** and send me the report.

## How it works

Providers usually block a site in one of two ways, and the program handles both.

| Block | What the program does |
| --- | --- |
| Your provider's DNS gives a wrong address for the site | Asks another DNS server for the address. |
| A filter reads the site name when you connect | Sends decoy packets that the filter sees and the site ignores, or splits the request so the filter can't read the name. |

### Methods

The Turkish version of GoodbyeDPI comes with seven scripts. They open different sites because they use different methods, and you have to try them one by one. This program has the same methods, plus more, and tries them for you.

| GoodbyeDPI script | Its options | Same method here |
| --- | --- | --- |
| `turkey_dnsredir` | `-5 --set-ttl 5` | `ttl=5+split` |
| `alternative`, `alternative3` | `--set-ttl 3` | `ttl=3` |
| `alternative2`, `alternative4` | `-5` | `ttl=auto+split` |
| `alternative5`, `alternative6` | `-9` | `badseq+badsum+split+noquic` |

Used for the whole connection:

- `ttl=N`: a decoy that expires after N network hops, before it reaches the site. With `auto`, N depends on how far away the site is.
- `badseq` and `badsum`: decoys with wrong sequence numbers or a wrong checksum, so the site ignores them.
- `split`: cuts the real request in two and sends the parts in reverse order.
- `splitname`: the same, but cut in the middle of the site name.
- `noquic`: blocks QUIC (HTTP/3), so browsers use normal connections.

Used only for a single site that nothing else opens, because they break many other sites (banks, for example):

- `tlsrec`: writes the request as two TLS records.
- `oob`: puts an extra "urgent" byte in the site name, which the site skips.
- `overlap`: puts a decoy in front of the request, which the site cuts off.
- `md5sig`: a decoy with a TCP signature, which the site throws away.

### Choosing yourself

You don't have to, but you can. The files are in `C:\Program Files\TenkisUnblock`, and changes work after you turn the program off and on.

- `method.txt`: write one method in it (for example `ttl=5+split`) to use that one on every network.
- `sites.txt`: one site and its method per line, for example `example.com splitname`. Use `none` to leave a site alone.

### Compared to the Turkish version of GoodbyeDPI

These are the two problems I found with it on my own connection:

- It sends DNS lookups to Yandex, and Yandex didn't return an address for `tr.rbxcdn.com`, where Roblox keeps its images.
- Many routers give Windows a local IPv6 address (`fe80::1`) as a DNS server. Lookups sent there got lost, so Windows kept waiting for answers.

DNS lookups took about 100 ms with it and take about 7 ms with this program.

## Build it yourself

You don't need to install anything. Click **Code > Download ZIP** and extract it.

- To run it without installing, double-click `TenkisUnblock.cmd`. It compiles the program with the compiler that comes with Windows and opens the window. `send-feedback.cmd` opens **Report a problem**.
- To make the setup file, run this in the folder: `powershell -ExecutionPolicy Bypass -File build.ps1 -Setup`

## Credits

- [WinDivert 2.2.2](https://github.com/basil00/WinDivert) by basil00 captures the packets. The files in `WinDivert` are unchanged from the official release and have their own [license](WinDivert/LICENSE).
- The idea comes from [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) by ValdikSS. The ideas for `tlsrec`, `oob`, `overlap` and `md5sig` come from [ByeDPI](https://github.com/hufrea/byedpi) by hufrea and [zapret](https://github.com/bol-van/zapret) by bol-van. No code was copied from them.

## Note

Check the laws where you live. Use it at your own risk.
